// browserprobe is a throwaway experiment: it talks to KeePassXC's local
// "browser integration" socket to find out whether kpenv could fetch entries
// through it (get-logins with keepassxc://by-path/... or by-uuid/...).
//
// Subcommands:
//
//	hello      key exchange + get-databasehash (read-only, no association)
//	associate  create an association (KeePassXC shows a dialog; it is written to the open database)
//	get URL... test-associate, then get-logins for each URL
//
// The association file holds a bearer credential for ONE database: keep it 0600.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
)

const socketName = "org.keepassxc.KeePassXC.BrowserServer"

func defaultEndpoint() string {
	if out, err := exec.Command("/usr/bin/getconf", "DARWIN_USER_TEMP_DIR").Output(); err == nil && len(out) > 0 {
		return filepath.Join(strings.TrimSpace(string(out)), socketName)
	}
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "app", "org.keepassxc.KeePassXC", socketName)
	}
	return filepath.Join(os.TempDir(), socketName)
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func unb64(v any) ([]byte, error) {
	s, _ := v.(string)
	return base64.StdEncoding.DecodeString(s)
}

func newNonce() [24]byte {
	var n [24]byte
	if _, err := rand.Read(n[:]); err != nil {
		panic(err)
	}
	return n
}

func increment(n [24]byte) [24]byte {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			break
		}
	}
	return n
}

type protoError struct{ code, msg string }

func (e *protoError) Error() string { return fmt.Sprintf("KeePassXC error %s: %s", e.code, e.msg) }

type session struct {
	conn     net.Conn
	dec      *json.Decoder
	clientID string
	pub, sec *[32]byte
	srv      *[32]byte
}

// exchange speaks the raw JSON stream of the local socket (not the
// native-messaging length-prefixed framing). Lock/unlock notifications that
// KeePassXC interleaves are skipped.
func (s *session) exchange(action string, req map[string]any) (map[string]any, error) {
	req["action"], req["clientID"] = action, s.clientID
	if err := json.NewEncoder(s.conn).Encode(req); err != nil {
		return nil, err
	}
	for {
		var reply map[string]any
		if err := s.dec.Decode(&reply); err != nil {
			return nil, err
		}
		a, _ := reply["action"].(string)
		if a == "database-locked" || a == "database-unlocked" {
			fmt.Fprintf(os.Stderr, "  (notification: %s)\n", a)
			continue
		}
		if a != action {
			return nil, fmt.Errorf("unexpected reply action %q (wanted %q): %v", a, action, reply)
		}
		if code, ok := reply["errorCode"]; ok {
			msg, _ := reply["error"].(string)
			return nil, &protoError{fmt.Sprint(code), msg}
		}
		return reply, nil
	}
}

func connect(endpoint string, timeout time.Duration) (*session, error) {
	conn, err := net.DialTimeout("unix", endpoint, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", endpoint, err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	pub, sec, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	id := newNonce()
	s := &session{conn: conn, dec: json.NewDecoder(io.LimitReader(conn, 4<<20)), clientID: b64(id[:]), pub: pub, sec: sec}
	n := newNonce()
	reply, err := s.exchange("change-public-keys", map[string]any{"publicKey": b64(pub[:]), "nonce": b64(n[:])})
	if err != nil {
		return nil, err
	}
	exp := increment(n)
	if got, err := unb64(reply["nonce"]); err != nil || !bytes.Equal(got, exp[:]) {
		return nil, errors.New("bad nonce in key exchange")
	}
	srv, err := unb64(reply["publicKey"])
	if err != nil || len(srv) != 32 {
		return nil, errors.New("bad server public key")
	}
	s.srv = new([32]byte)
	copy(s.srv[:], srv)
	return s, nil
}

// call sends one encrypted request and returns the decrypted reply.
func (s *session) call(action string, plain map[string]any, trigger bool) (map[string]any, error) {
	plain["action"] = action
	pj, err := json.Marshal(plain)
	if err != nil {
		return nil, err
	}
	n := newNonce()
	req := map[string]any{"nonce": b64(n[:]), "message": b64(box.Seal(nil, pj, &n, s.srv, s.sec))}
	if trigger {
		req["triggerUnlock"] = "true"
	}
	reply, err := s.exchange(action, req)
	if err != nil {
		return nil, err
	}
	exp := increment(n)
	if got, err := unb64(reply["nonce"]); err != nil || !bytes.Equal(got, exp[:]) {
		return nil, errors.New("bad reply nonce")
	}
	ct, err := unb64(reply["message"])
	if err != nil {
		return nil, err
	}
	pt, ok := box.Open(nil, ct, &exp, s.srv, s.sec)
	if !ok {
		return nil, errors.New("reply authentication failed")
	}
	var out map[string]any
	if err := json.Unmarshal(pt, &out); err != nil {
		return nil, err
	}
	return out, nil
}

type assoc struct {
	ID   string `json:"id"`
	Key  string `json:"key"` // public identification key (base64)
	Hash string `json:"hash"`
}

func loadAssoc(path string) (assoc, error) {
	var a assoc
	b, err := os.ReadFile(path)
	if err != nil {
		return a, err
	}
	return a, json.Unmarshal(b, &a)
}

func mask(v any, reveal bool) string {
	s, _ := v.(string)
	if reveal {
		return fmt.Sprintf("%q", s)
	}
	h := sha256.Sum256([]byte(s))
	return fmt.Sprintf("<len=%d sha256=%s>", len(s), hex.EncodeToString(h[:])[:8])
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: probe hello|associate|get [flags] [url...]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	endpoint := fs.String("endpoint", defaultEndpoint(), "KeePassXC browser socket")
	assocFile := fs.String("assoc", ".probe-assoc.json", "association file")
	trigger := fs.Bool("trigger", false, "send triggerUnlock (opens the unlock dialog if the database is locked)")
	reveal := fs.Bool("reveal", false, "print passwords in clear (test database only)")
	timeout := fs.Duration("timeout", 120*time.Second, "overall timeout (dialogs wait for you)")
	_ = fs.Parse(os.Args[2:])

	s, err := connect(*endpoint, *timeout)
	if err != nil {
		fatal(err)
	}
	defer s.conn.Close()
	fmt.Println("key exchange OK")

	switch cmd {
	case "hello":
		out, err := s.call("get-databasehash", map[string]any{}, *trigger)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("get-databasehash: version=%v hash=%v success=%v\n", out["version"], out["hash"], out["success"])

	case "associate":
		idPub, _, err := box.GenerateKey(rand.Reader)
		if err != nil {
			fatal(err)
		}
		fmt.Println("sending associate: KeePassXC will show a dialog; approve it ONLY if it names the test database")
		out, err := s.call("associate", map[string]any{"key": b64(s.pub[:]), "idKey": b64(idPub[:])}, *trigger)
		if err != nil {
			fatal(err)
		}
		a := assoc{ID: fmt.Sprint(out["id"]), Key: b64(idPub[:]), Hash: fmt.Sprint(out["hash"])}
		data, _ := json.MarshalIndent(a, "", "  ")
		if err := os.WriteFile(*assocFile, data, 0o600); err != nil {
			fatal(err)
		}
		fmt.Printf("associated: id=%q hash=%s -> %s (0600)\n", a.ID, a.Hash, *assocFile)

	case "get":
		a, err := loadAssoc(*assocFile)
		if err != nil {
			fatal(fmt.Errorf("no association (%v): run `probe associate` first", err))
		}
		keys := []map[string]string{{"id": a.ID, "key": a.Key}}
		ta, err := s.call("test-associate", map[string]any{"id": a.ID, "key": a.Key}, *trigger)
		if err != nil {
			fatal(err)
		}
		fmt.Printf("test-associate: success=%v id=%v\n", ta["success"], ta["id"])
		for _, u := range fs.Args() {
			fmt.Printf("\n== get-logins url=%s\n", u)
			out, err := s.call("get-logins", map[string]any{"url": u, "keys": keys}, *trigger)
			if err != nil {
				fmt.Printf("   -> %v\n", err)
				continue
			}
			entries, _ := out["entries"].([]any)
			fmt.Printf("   count=%v entries=%d\n", out["count"], len(entries))
			for i, e := range entries {
				m, _ := e.(map[string]any)
				names := make([]string, 0, len(m))
				for k := range m {
					names = append(names, k)
				}
				sort.Strings(names)
				fmt.Printf("   [%d] fields=%v\n", i, names)
				fmt.Printf("       name=%v login=%v group=%v uuid=%v\n", m["name"], m["login"], m["group"], m["uuid"])
				fmt.Printf("       password=%s\n", mask(m["password"], *reveal))
				if sf, ok := m["stringFields"]; ok {
					fmt.Printf("       stringFields=%v\n", sf)
				}
			}
		}

	case "groups":
		// Prints the decrypted reply of get-database-groups as-is (group
		// names/UUIDs only; no secrets are expected in this response).
		if a, aerr := loadAssoc(*assocFile); aerr == nil {
			if _, err := s.call("test-associate", map[string]any{"id": a.ID, "key": a.Key}, *trigger); err != nil {
				fatal(err)
			}
		}
		out, err := s.call("get-database-groups", map[string]any{}, *trigger)
		if err != nil {
			fatal(err)
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(data))

	case "entries":
		// Prints the decrypted reply of get-database-entries as-is, with any
		// "password" values replaced by a length/hash mask.
		if a, aerr := loadAssoc(*assocFile); aerr == nil {
			if _, err := s.call("test-associate", map[string]any{"id": a.ID, "key": a.Key}, *trigger); err != nil {
				fatal(err)
			}
		}
		out, err := s.call("get-database-entries", map[string]any{}, *trigger)
		if err != nil {
			fatal(err)
		}
		if es, ok := out["entries"].([]any); ok {
			for _, e := range es {
				if m, ok := e.(map[string]any); ok {
					if _, has := m["password"]; has {
						m["password"] = mask(m["password"], false)
					}
				}
			}
		}
		data, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(data))

	default:
		fatal(fmt.Errorf("unknown command %q", cmd))
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "probe:", err)
	os.Exit(1)
}
