package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCleanEnv(t *testing.T) {
	in := []string{"A=1", "KPENV_PASSWORD=secret", "KPENV_DB=/x", "B=2"}
	got := cleanEnv(in)
	if len(got) != 3 {
		t.Fatalf("got %v", got)
	}
	for _, e := range got {
		if strings.HasPrefix(e, "KPENV_PASSWORD=") {
			t.Errorf("password leaked: %v", got)
		}
	}
}

func fakeCLI(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fake")
	if err := os.WriteFile(p, []byte("#!/bin/sh\nread pw\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunArgsOrderAndDoubleDash(t *testing.T) {
	r := NewResolver(fakeCLI(t, `echo "$*"`), "db.kdbx", "/k.key", "pw")
	got, err := r.Resolve("kp://-x")
	if err != nil {
		t.Fatal(err)
	}
	want := "show -q -s -a Password -k /k.key -- db.kdbx -x"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
	// Without a key file there is no -k, but "--" is still present.
	r = NewResolver(fakeCLI(t, `echo "$*"`), "db.kdbx", "", "pw")
	got, _ = r.Resolve("kp://G/E/username")
	if got != "show -q -s -a UserName -- db.kdbx G/E" {
		t.Errorf("got %q", got)
	}
}

func TestResolveRejectsBadRefs(t *testing.T) {
	r := NewResolver(fakeCLI(t, `echo ok`), "db.kdbx", "", "pw")
	for _, ref := range []string{
		"G/E",                // missing kp:// prefix
		"kp://G/E?attr=a\nb", // newline in attribute
		"kp://G/E\x00x",      // NUL in entry
		"kp://",              // empty
		"kp://G/E?attr=",     // empty attribute
	} {
		if _, err := r.Resolve(ref); err == nil {
			t.Errorf("expected error for %q", ref)
		}
	}
}

func TestWriteFileAtomicTightensPermissions(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out")
	if err := os.WriteFile(dst, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(dst, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(dst)
	st, _ := os.Stat(dst)
	if string(b) != "secret" || st.Mode().Perm() != 0o600 {
		t.Errorf("content %q perm %v", b, st.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("leftover temp files: %v", entries)
	}
}

// TestRealCLIKeyFile exercises the real keepassxc-cli: key file + password,
// an entry whose name starts with "-", and `--` handling.
func TestRealCLIKeyFile(t *testing.T) {
	cli, err := exec.LookPath("keepassxc-cli")
	if err != nil {
		t.Skip("keepassxc-cli not installed")
	}
	dir := t.TempDir()
	db, kf := filepath.Join(dir, "t.kdbx"), filepath.Join(dir, "kf.key")
	if err := os.WriteFile(kf, []byte("0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sh := func(stdin string, args ...string) {
		t.Helper()
		c := exec.Command(cli, args...)
		c.Stdin = strings.NewReader(stdin)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	sh("pw1\npw1\n", "db-create", "-p", "-k", kf, db)
	sh("pw1\n", "mkdir", "-k", kf, "-q", db, "G")
	sh("pw1\nSEC1\n", "add", "-k", kf, "-q", "-p", db, "G/Demo")
	sh("pw1\nSEC2\n", "add", "-k", kf, "-q", "-p", db, "--", "-x")

	r := NewResolver(cli, db, kf, "pw1")
	if err := r.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}
	for ref, want := range map[string]string{"kp://G/Demo": "SEC1", "kp://-x": "SEC2"} {
		if got, err := r.Resolve(ref); err != nil || got != want {
			t.Errorf("%s: got %q err %v, want %q", ref, got, err, want)
		}
	}
	if err := NewResolver(cli, db, "", "pw1").Verify(); err == nil {
		t.Error("expected failure without the key file")
	}
	if err := NewResolver(cli, db, kf, "wrong").Verify(); err == nil {
		t.Error("expected failure with wrong password")
	}
}
