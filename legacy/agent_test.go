//go:build unix

package main

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type testAgent struct {
	c   *AgentClient
	p   agentPaths
	srv *agentServer
	clk *fakeClock
}

// startTestAgent runs an in-process agent with a controllable clock. The janitor
// is effectively disabled (huge tick); tests call srv.sweep() themselves.
func startTestAgent(t *testing.T) *testAgent {
	t.Helper()
	// Socket paths have a ~104 char limit, so avoid long t.TempDir() names.
	dir, err := os.MkdirTemp("", "kp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := agentPaths{dir, filepath.Join(dir, "a.sock"), filepath.Join(dir, "a.token"), filepath.Join(dir, "a.lock")}
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	srv := newAgentServer(p)
	srv.now = clk.Now
	srv.tick = time.Hour
	srv.grace = 30 * time.Second
	go func() {
		if err := srv.serve(); err != nil {
			t.Logf("serve error: %v", err)
		}
	}()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(p.sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	tok, err := os.ReadFile(p.token)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.shutdown)
	return &testAgent{c: &AgentClient{p: p, token: string(tok)}, p: p, srv: srv, clk: clk}
}

func (a *testAgent) put(t *testing.T, key, val string, ttl, max time.Duration) {
	t.Helper()
	if _, err := a.c.call(agentReq{Op: "put", Key: key, Value: val, TTL: ttl.Milliseconds(), Max: max.Milliseconds()}); err != nil {
		t.Fatal(err)
	}
}

func (a *testAgent) get(t *testing.T, key string, renew time.Duration) (string, bool) {
	t.Helper()
	r, err := a.c.call(agentReq{Op: "get", Key: key, TTL: renew.Milliseconds()})
	if err != nil {
		t.Fatal(err)
	}
	return r.Value, r.Found
}

func TestCachePutGet(t *testing.T) {
	a := startTestAgent(t)
	a.put(t, "k1", "S3cr3t!", time.Minute, time.Hour)
	if v, ok := a.get(t, "k1", time.Minute); !ok || v != "S3cr3t!" {
		t.Errorf("got %q %v", v, ok)
	}
	if _, ok := a.get(t, "missing", time.Minute); ok {
		t.Error("unexpected hit")
	}
	// An empty secret is a legitimate value and must still be a hit.
	a.put(t, "empty", "", time.Minute, time.Hour)
	if v, ok := a.get(t, "empty", time.Minute); !ok || v != "" {
		t.Errorf("empty value: got %q %v", v, ok)
	}
}

func TestSlidingTTLWithAbsoluteMax(t *testing.T) {
	a := startTestAgent(t)
	a.put(t, "k", "v", 10*time.Second, 25*time.Second)
	a.clk.Advance(8 * time.Second) // t=8, expires t=10 -> renew to t=18
	if _, ok := a.get(t, "k", 10*time.Second); !ok {
		t.Fatal("expected hit at t=8")
	}
	a.clk.Advance(8 * time.Second) // t=16 (would have expired at 10 without renewal)
	if _, ok := a.get(t, "k", 10*time.Second); !ok {
		t.Fatal("expected renewed hit at t=16")
	}
	// renewed to min(16+10=26, deadline 25) = 25
	a.clk.Advance(8 * time.Second) // t=24, still before the cap
	if _, ok := a.get(t, "k", 10*time.Second); !ok {
		t.Fatal("expected hit at t=24")
	}
	a.clk.Advance(2 * time.Second) // t=26 > deadline 25: renewal must not extend past it
	if _, ok := a.get(t, "k", 10*time.Second); ok {
		t.Fatal("entry must expire at the absolute max")
	}
}

func TestExpiryIsCheckedOnGetWithWallClock(t *testing.T) {
	a := startTestAgent(t)
	a.put(t, "k", "v", 10*time.Second, time.Hour)
	a.clk.Advance(11 * time.Second) // e.g. the laptop slept; no janitor ran
	if _, ok := a.get(t, "k", time.Minute); ok {
		t.Fatal("expired entry served")
	}
	a.srv.mu.Lock()
	n := len(a.srv.entries)
	a.srv.mu.Unlock()
	if n != 0 {
		t.Errorf("expired entry not wiped, %d left", n)
	}
}

func TestSweepAndIdleExit(t *testing.T) {
	a := startTestAgent(t)
	a.put(t, "k", "v", 10*time.Second, time.Hour)
	if a.srv.sweep() {
		t.Error("must not exit while holding entries")
	}
	a.clk.Advance(11 * time.Second)
	if a.srv.sweep() { // purges, becomes empty, starts the idle timer
		t.Error("must not exit immediately")
	}
	a.clk.Advance(29 * time.Second)
	if a.srv.sweep() {
		t.Error("exit before grace period")
	}
	a.clk.Advance(2 * time.Second)
	if !a.srv.sweep() {
		t.Error("expected exit after being empty for the grace period")
	}
}

func TestPutValidation(t *testing.T) {
	a := startTestAgent(t)
	for name, r := range map[string]agentReq{
		"no key": {Op: "put", Value: "v", TTL: 1000, Max: 1000},
		"no ttl": {Op: "put", Key: "k", Value: "v", Max: 1000},
		"no max": {Op: "put", Key: "k", Value: "v", TTL: 1000},
	} {
		if _, err := a.c.call(r); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestRejectsBadToken(t *testing.T) {
	a := startTestAgent(t)
	a.put(t, "k", "v", time.Minute, time.Hour)
	bad := &AgentClient{p: a.p, token: "wrong"}
	if _, err := bad.call(agentReq{Op: "get", Key: "k", TTL: 1000}); err == nil {
		t.Error("expected unauthorized")
	}
}

func TestClearWipesAndRemovesFiles(t *testing.T) {
	a := startTestAgent(t)
	a.put(t, "k", "v", time.Minute, time.Hour)
	if _, err := a.c.call(agentReq{Op: "clear"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		_, e1 := os.Stat(a.p.sock)
		_, e2 := os.Stat(a.p.token)
		if os.IsNotExist(e1) && os.IsNotExist(e2) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("socket/token not removed after clear")
}

func TestSingleInstanceLock(t *testing.T) {
	a := startTestAgent(t)
	second := newAgentServer(a.p)
	if err := second.serve(); !errors.Is(err, errAlreadyRunning) {
		t.Errorf("second agent: got %v, want errAlreadyRunning", err)
	}
	// The first agent must still be reachable (its socket was not replaced).
	if _, err := a.c.call(agentReq{Op: "ping"}); err != nil {
		t.Errorf("first agent broken by second: %v", err)
	}
}

func TestEnsureDirRejectsSymlinkAndOpenPerms(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureDir(link); err == nil {
		t.Error("symlinked agent dir must be rejected")
	}
	if st, _ := os.Stat(target); st.Mode().Perm() != 0o755 {
		t.Errorf("target dir permissions were modified: %v", st.Mode().Perm())
	}
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ensureDir(open); err == nil {
		t.Error("world-readable agent dir must be rejected")
	}
	fresh := filepath.Join(base, "fresh")
	if err := ensureDir(fresh); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(fresh); st.Mode().Perm() != 0o700 {
		t.Errorf("new dir mode %v, want 0700", st.Mode().Perm())
	}
}

// countingSecrets is an uncached backend that records how often it is used.
type countingSecrets struct{ calls int }

func (c *countingSecrets) Resolve(ref string) (string, error) {
	c.calls++
	return "value-of-" + ref, nil
}

func (c *countingSecrets) ReplaceAll(s string) (string, error) { return replaceRefs(s, c.Resolve) }

func TestCachedSecretsHitMissAndInvalidation(t *testing.T) {
	a := startTestAgent(t)
	inner := &countingSecrets{}
	cs := &cachedSecrets{ac: a.c, inner: inner, fp: "db|1|100", ttl: 10 * time.Second, max: time.Hour}

	for i := 0; i < 3; i++ {
		if v, err := cs.Resolve("kp://A/B"); err != nil || v != "value-of-kp://A/B" {
			t.Fatalf("got %q %v", v, err)
		}
	}
	if inner.calls != 1 {
		t.Errorf("backend called %d times, want 1 (rest are cache hits)", inner.calls)
	}

	// The database file changed (new mtime/size): the old value must not be served.
	cs2 := &cachedSecrets{ac: a.c, inner: inner, fp: "db|2|100", ttl: 10 * time.Second, max: time.Hour}
	if _, err := cs2.Resolve("kp://A/B"); err != nil || inner.calls != 2 {
		t.Errorf("changed db fingerprint must miss: calls=%d err=%v", inner.calls, err)
	}

	// Expired entries are fetched again.
	a.clk.Advance(11 * time.Second)
	if _, err := cs.Resolve("kp://A/B"); err != nil || inner.calls != 3 {
		t.Errorf("expired entry must miss: calls=%d err=%v", inner.calls, err)
	}

	// Mixed template: only references not yet cached hit the backend.
	before := inner.calls
	if _, err := cs.ReplaceAll("x={{ kp://A/B }} y={{ kp://C/D }}"); err != nil {
		t.Fatal(err)
	}
	if inner.calls != before+1 {
		t.Errorf("expected exactly one backend call for the new ref, got %d", inner.calls-before)
	}
}

func TestCachedSecretsDoesNotCacheErrors(t *testing.T) {
	a := startTestAgent(t)
	cs := &cachedSecrets{ac: a.c, inner: failingSecrets{}, fp: "db", ttl: time.Minute, max: time.Hour}
	if _, err := cs.Resolve("kp://X/Y"); err == nil {
		t.Fatal("expected backend error")
	}
	st, _ := a.c.call(agentReq{Op: "status"})
	if st.Count != 0 {
		t.Errorf("error result was cached (%d entries)", st.Count)
	}
}

type failingSecrets struct{}

func (failingSecrets) Resolve(string) (string, error)    { return "", errors.New("boom") }
func (failingSecrets) ReplaceAll(string) (string, error) { return "", errors.New("boom") }
