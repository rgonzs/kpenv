package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseConfig(t *testing.T) {
	m, err := parseConfig("# comment\n\ndb = ~/secrets.kdbx\nfuture = 1\n")
	if err != nil {
		t.Fatal(err)
	}
	if m["db"] != "~/secrets.kdbx" || m["future"] != "1" {
		t.Errorf("got %v", m)
	}
	if _, err := parseConfig("garbage\n"); err == nil {
		t.Error("expected error for line without '='")
	}
}

func TestExpandPath(t *testing.T) {
	home, _ := os.UserHomeDir()
	if got := expandPath("~/x.kdbx"); got != filepath.Join(home, "x.kdbx") {
		t.Errorf("got %q", got)
	}
	t.Setenv("KPDIR", "/data")
	if got := expandPath("$KPDIR/x.kdbx"); got != "/data/x.kdbx" {
		t.Errorf("got %q", got)
	}
}

func TestDBPrecedenceAndSave(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "a.kdbx")
	if err := os.WriteFile(db, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "sub", "config")
	t.Setenv("KPENV_CONFIG", cfg)
	t.Setenv("KPENV_DB", "")

	if v, _ := defaultDB(); v != "" {
		t.Errorf("expected empty, got %q", v)
	}
	if _, err := saveDB(db); err != nil {
		t.Fatal(err)
	}
	if v, src := defaultDB(); v != db || src != cfg {
		t.Errorf("config: got %q from %q", v, src)
	}
	st, _ := os.Stat(cfg)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("config perm %v", st.Mode().Perm())
	}
	t.Setenv("KPENV_DB", "/from/env.kdbx")
	if v, src := defaultDB(); v != "/from/env.kdbx" || src != "KPENV_DB" {
		t.Errorf("env should win: got %q from %q", v, src)
	}
	if _, err := saveDB(filepath.Join(dir, "missing.kdbx")); err == nil {
		t.Error("expected error for missing db")
	}
}

func TestSetConfigKeyPreservesOtherKeys(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "cfg", "config")
	t.Setenv("KPENV_CONFIG", cfg)
	if _, err := setConfigKey("db", "/a.kdbx"); err != nil {
		t.Fatal(err)
	}
	if _, err := setConfigKey("cache", "15m"); err != nil {
		t.Fatal(err)
	}
	if _, err := setConfigKey("db", "/b.kdbx"); err != nil { // must not drop cache
		t.Fatal(err)
	}
	m, _, err := loadConfigMap()
	if err != nil || m["db"] != "/b.kdbx" || m["cache"] != "15m" {
		t.Fatalf("got %v err %v", m, err)
	}
	ttl, max, on := cacheDefaults()
	if !on || ttl != 15*time.Minute || max != defaultCacheMax {
		t.Errorf("cacheDefaults: %v %v %v", ttl, max, on)
	}
	if _, err := setConfigKey("cache", ""); err != nil { // "off" removes the key
		t.Fatal(err)
	}
	if _, _, on := cacheDefaults(); on {
		t.Error("cache should be off after removal")
	}
	if m, _, _ := loadConfigMap(); m["db"] != "/b.kdbx" {
		t.Errorf("db lost: %v", m)
	}
	st, _ := os.Stat(cfg)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("config perm %v", st.Mode().Perm())
	}
}
