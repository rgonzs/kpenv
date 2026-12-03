package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseEnv(t *testing.T) {
	vars, err := parseEnv("# c\nA=1\nexport B=\"x y\"\nC='z' \nD=kp://G/E # note\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []EnvVar{{"A", "1"}, {"B", "x y"}, {"C", "z"}, {"D", "kp://G/E"}}
	if len(vars) != len(want) {
		t.Fatalf("got %v", vars)
	}
	for i := range want {
		if vars[i] != want[i] {
			t.Errorf("%d: got %v want %v", i, vars[i], want[i])
		}
	}
}

func TestSplitRef(t *testing.T) {
	cases := []struct{ in, entry, attr string }{
		{"kp://Servers/PG", "Servers/PG", "password"},
		{"kp://Servers/PG/username", "Servers/PG", "username"},
		{"kp://Servers/PG?attr=Token", "Servers/PG", "Token"},
	}
	for _, c := range cases {
		e, a, err := splitRef(c.in)
		if err != nil || e != c.entry || a != c.attr {
			t.Errorf("%s -> %q %q %v", c.in, e, a, err)
		}
	}
}

func TestReplaceAllWithFakeCLI(t *testing.T) {
	dir := t.TempDir()
	cli := filepath.Join(dir, "fake")
	// Echoes "<attr>:<entry>" after consuming the password from stdin.
	script := "#!/bin/sh\nread pw\n[ \"$pw\" = secret ] || { echo bad >&2; exit 1; }\n" +
		"for last; do :; done\nattr=$5\necho \"$attr:$last\"\n"
	if err := os.WriteFile(cli, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	r := NewResolver(cli, "db.kdbx", "", "secret")
	got, err := r.ReplaceAll("u={{ kp://G/E/username }} p=kp://G/E")
	if err != nil {
		t.Fatal(err)
	}
	if got != "u=UserName:G/E p=Password:G/E" {
		t.Errorf("got %q", got)
	}
	bad := NewResolver(cli, "db.kdbx", "", "wrong")
	if _, err := bad.ReplaceAll("kp://G/E"); err == nil {
		t.Error("expected error with wrong password")
	}
}
