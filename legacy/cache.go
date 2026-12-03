package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// cachedSecrets wraps another Secrets implementation with the agent cache.
// Hits are served by the agent without touching keepassxc-cli or prompting;
// misses go to inner (which prompts for the password lazily) and the value is
// stored for later. Any agent failure silently degrades to uncached behaviour.
type cachedSecrets struct {
	ac    *AgentClient
	inner Secrets
	fp    string // database fingerprint: path + mtime + size
	ttl   time.Duration
	max   time.Duration
}

// key is an opaque hash: the agent never learns database paths or refs.
// Because the fingerprint includes the database mtime and size, saving a
// change in KeePassXC automatically invalidates previously cached values.
func (c *cachedSecrets) key(ref string) string {
	h := sha256.Sum256([]byte(c.fp + "\x00" + ref))
	return hex.EncodeToString(h[:])
}

func (c *cachedSecrets) Resolve(ref string) (string, error) {
	k := c.key(ref)
	if resp, err := c.ac.call(agentReq{Op: "get", Key: k, TTL: c.ttl.Milliseconds()}); err == nil && resp.Found {
		return resp.Value, nil
	}
	v, err := c.inner.Resolve(ref)
	if err != nil {
		return "", err
	}
	_, _ = c.ac.call(agentReq{Op: "put", Key: k, Value: v, TTL: c.ttl.Milliseconds(), Max: c.max.Milliseconds()})
	return v, nil
}

func (c *cachedSecrets) ReplaceAll(s string) (string, error) {
	return replaceRefs(s, c.Resolve)
}

// dbFingerprint identifies a specific version of the database file.
func dbFingerprint(db string) (string, error) {
	abs, err := filepath.Abs(expandPath(db))
	if err != nil {
		return "", err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s|%d|%d", abs, st.ModTime().UnixNano(), st.Size()), nil
}

// lazyResolver calls keepassxc-cli directly, prompting for the master
// password only when the first reference actually has to be resolved.
type lazyResolver struct {
	cli, db, keyfile string
	r                *Resolver
}

func (l *lazyResolver) get() (*Resolver, error) {
	if l.r == nil {
		pw, err := getPassword(l.db)
		if err != nil {
			return nil, err
		}
		l.r = NewResolver(l.cli, l.db, l.keyfile, pw)
	}
	return l.r, nil
}

func (l *lazyResolver) Resolve(ref string) (string, error) {
	r, err := l.get()
	if err != nil {
		return "", err
	}
	return r.Resolve(ref)
}

func (l *lazyResolver) ReplaceAll(s string) (string, error) {
	return replaceRefs(s, l.Resolve)
}

func cmdCache(args []string) {
	if len(args) == 0 || (args[0] != "clear" && args[0] != "status") {
		fail(errors.New("usage: kpenv cache clear | status"))
	}
	ac, err := connectAgent()
	if err != nil {
		fmt.Println("cache is empty (no agent running)")
		return
	}
	switch args[0] {
	case "clear":
		if _, err := ac.call(agentReq{Op: "clear"}); err != nil {
			fail(err)
		}
		fmt.Println("cache cleared")
	case "status":
		resp, err := ac.call(agentReq{Op: "status"})
		if err != nil {
			fail(err)
		}
		if resp.Count == 0 {
			fmt.Println("cache is empty")
			return
		}
		left := time.Until(time.Unix(resp.Next, 0)).Round(time.Second)
		fmt.Printf("%d cached secret(s); next expiry in %s\n", resp.Count, left)
	}
}
