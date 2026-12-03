package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The agent is a small per-user secret CACHE. It never sees the master
// password and never runs keepassxc-cli: clients resolve secrets themselves
// (prompting for the password on a miss) and hand the resulting values to the
// agent, which keeps them in memory for a limited time.
//
// Transport is an AF_UNIX socket inside a private per-user directory, and
// every request must carry a random token stored (0600) in that directory.
// Cache keys are opaque hashes, so the agent does not learn database paths or
// reference names.

const (
	maxEntries  = 1024
	maxValueLen = 64 << 10
)

var errAlreadyRunning = errors.New("agent already running")

type agentPaths struct{ dir, sock, token, lock string }

func defaultPaths() (agentPaths, error) {
	dir, err := baseDir()
	if err != nil {
		return agentPaths{}, err
	}
	return agentPaths{
		dir:   dir,
		sock:  filepath.Join(dir, "agent.sock"),
		token: filepath.Join(dir, "agent.token"),
		lock:  filepath.Join(dir, "agent.lock"),
	}, nil
}

type agentReq struct {
	Token string `json:"token"`
	Op    string `json:"op"` // ping | get | put | clear | status
	Key   string `json:"key,omitempty"`
	Value string `json:"value,omitempty"`
	TTL   int64  `json:"ttl_ms,omitempty"` // get: renew to now+ttl; put: initial ttl
	Max   int64  `json:"max_ms,omitempty"` // put: absolute lifetime cap
}

type agentResp struct {
	OK    bool   `json:"ok"`
	Found bool   `json:"found,omitempty"`
	Value string `json:"value,omitempty"`
	Error string `json:"error,omitempty"`
	Count int    `json:"count,omitempty"`
	Next  int64  `json:"next,omitempty"` // unix seconds of the earliest expiry
}

func ms(n int64) time.Duration { return time.Duration(n) * time.Millisecond }

// wipe zeroes a secret buffer and releases its memory lock (best effort).
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
	unlockMem(b)
}

// ---- server ----

type cacheEntry struct {
	val      []byte
	expires  time.Time // sliding
	deadline time.Time // absolute cap, never extended
}

type agentServer struct {
	p     agentPaths
	now   func() time.Time // wall clock (monotonic reading stripped)
	tick  time.Duration    // janitor interval
	grace time.Duration    // exit after being empty this long

	token string

	mu         sync.Mutex // protects entries, emptySince, ln
	entries    map[string]*cacheEntry
	emptySince time.Time
	ln         net.Listener

	once sync.Once
	done chan struct{}
}

func newAgentServer(p agentPaths) *agentServer {
	return &agentServer{
		p:       p,
		now:     func() time.Time { return time.Now().Round(0) },
		tick:    15 * time.Second,
		grace:   30 * time.Second,
		entries: map[string]*cacheEntry{},
		done:    make(chan struct{}),
	}
}

func (s *agentServer) shutdown() {
	s.once.Do(func() {
		close(s.done)
		s.mu.Lock()
		if s.ln != nil {
			s.ln.Close()
		}
		s.mu.Unlock()
	})
}

func (s *agentServer) wipeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.entries {
		wipe(e.val)
		delete(s.entries, k)
	}
}

func (s *agentServer) serve() error {
	if err := ensureDir(s.p.dir); err != nil {
		return err
	}
	// Single instance: the lock is held for the agent's whole life, so a
	// competing agent exits instead of replacing our socket.
	release, err := acquireLock(s.p.lock)
	if err != nil {
		return errAlreadyRunning
	}
	defer release()

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	s.token = hex.EncodeToString(raw)
	// Token first, socket second: a client that can connect can read the token.
	if err := os.WriteFile(s.p.token, []byte(s.token), 0o600); err != nil {
		return err
	}
	_ = os.Remove(s.p.sock) // stale socket (safe: we hold the lock)
	ln, err := net.Listen("unix", s.p.sock)
	if err != nil {
		os.Remove(s.p.token)
		return err
	}
	_ = os.Chmod(s.p.sock, 0o600)
	defer func() {
		ln.Close()
		os.Remove(s.p.sock)
		os.Remove(s.p.token)
		s.wipeAll()
	}()

	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	select {
	case <-s.done: // shutdown was requested before the listener existed
		return nil
	default:
	}
	go s.janitor()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return nil
			default:
				return err
			}
		}
		go s.handle(conn)
	}
}

func (s *agentServer) janitor() {
	t := time.NewTicker(s.tick)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			if s.sweep() {
				s.shutdown()
				return
			}
		}
	}
}

// sweep drops expired entries (using the wall clock, so time spent suspended
// counts) and reports whether the agent has been empty long enough to exit.
func (s *agentServer) sweep() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, e := range s.entries {
		if !now.Before(e.expires) {
			wipe(e.val)
			delete(s.entries, k)
		}
	}
	if len(s.entries) > 0 {
		s.emptySince = time.Time{}
		return false
	}
	if s.emptySince.IsZero() {
		s.emptySince = now
		return false
	}
	return now.Sub(s.emptySince) >= s.grace
}

func (s *agentServer) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	var req agentReq
	if err := json.NewDecoder(io.LimitReader(conn, 2*maxValueLen)).Decode(&req); err != nil {
		return
	}
	enc := json.NewEncoder(conn)
	if subtle.ConstantTimeCompare([]byte(req.Token), []byte(s.token)) != 1 {
		_ = enc.Encode(agentResp{Error: "unauthorized"})
		return
	}
	switch req.Op {
	case "ping":
		_ = enc.Encode(agentResp{OK: true})
	case "get":
		_ = enc.Encode(s.opGet(req))
	case "put":
		_ = enc.Encode(s.opPut(req))
	case "status":
		_ = enc.Encode(s.opStatus())
	case "clear":
		s.wipeAll()
		_ = enc.Encode(agentResp{OK: true})
		s.shutdown()
	default:
		_ = enc.Encode(agentResp{Error: "unknown op"})
	}
}

func (s *agentServer) opGet(req agentReq) agentResp {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	e, ok := s.entries[req.Key]
	if !ok {
		return agentResp{OK: true}
	}
	if !now.Before(e.expires) { // expired (checked here too, not only by the janitor)
		wipe(e.val)
		delete(s.entries, req.Key)
		return agentResp{OK: true}
	}
	if req.TTL > 0 { // sliding renewal, never beyond the absolute deadline
		exp := now.Add(ms(req.TTL))
		if exp.After(e.deadline) {
			exp = e.deadline
		}
		e.expires = exp
	}
	return agentResp{OK: true, Found: true, Value: string(e.val)}
}

func (s *agentServer) opPut(req agentReq) agentResp {
	if req.Key == "" || req.TTL <= 0 || req.Max <= 0 || len(req.Value) > maxValueLen {
		return agentResp{Error: "invalid put"}
	}
	ttl, max := ms(req.TTL), ms(req.Max)
	if ttl > max {
		ttl = max
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, exists := s.entries[req.Key]
	if !exists && len(s.entries) >= maxEntries {
		return agentResp{Error: "cache full"}
	}
	if exists {
		wipe(old.val)
	}
	b := []byte(req.Value)
	lockMem(b)
	now := s.now()
	s.entries[req.Key] = &cacheEntry{val: b, expires: now.Add(ttl), deadline: now.Add(max)}
	s.emptySince = time.Time{}
	return agentResp{OK: true}
}

func (s *agentServer) opStatus() agentResp {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := agentResp{OK: true, Count: len(s.entries)}
	for _, e := range s.entries {
		if r.Next == 0 || e.expires.Unix() < r.Next {
			r.Next = e.expires.Unix()
		}
	}
	return r
}

// ---- client ----

type AgentClient struct {
	p     agentPaths
	token string
}

// connectAgent returns a client if an agent is running and reachable.
func connectAgent() (*AgentClient, error) {
	p, err := defaultPaths()
	if err != nil {
		return nil, err
	}
	if err := verifyDir(p.dir); err != nil {
		return nil, err
	}
	tok, err := os.ReadFile(p.token)
	if err != nil {
		return nil, err
	}
	c := &AgentClient{p: p, token: strings.TrimSpace(string(tok))}
	if _, err := c.call(agentReq{Op: "ping"}); err != nil {
		return nil, err
	}
	return c, nil
}

// ensureAgent connects to the agent, starting it in the background if needed.
func ensureAgent() (*AgentClient, error) {
	if c, err := connectAgent(); err == nil {
		return c, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, "agent")
	cmd.SysProcAttr = detachAttr()
	cmd.Env = cleanEnv(os.Environ()) // stdin/stdout/stderr default to the null device
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	_ = cmd.Process.Release()
	for i := 0; i < 30; i++ {
		time.Sleep(100 * time.Millisecond)
		if c, err := connectAgent(); err == nil {
			return c, nil
		}
	}
	return nil, errors.New("agent did not start")
}

func (c *AgentClient) call(r agentReq) (agentResp, error) {
	r.Token = c.token
	conn, err := net.DialTimeout("unix", c.p.sock, 3*time.Second)
	if err != nil {
		return agentResp{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if err := json.NewEncoder(conn).Encode(r); err != nil {
		return agentResp{}, err
	}
	var resp agentResp
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return agentResp{}, err
	}
	if !resp.OK {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}

// cmdAgent is the internal entry point (`kpenv agent`), started on demand.
func cmdAgent(args []string) {
	harden()
	p, err := defaultPaths()
	if err != nil {
		os.Exit(1)
	}
	srv := newAgentServer(p)
	sig := make(chan os.Signal, 2)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() { <-sig; srv.shutdown() }()
	if err := srv.serve(); err != nil && !errors.Is(err, errAlreadyRunning) {
		os.Exit(1)
	}
}
