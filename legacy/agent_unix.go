//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// baseDir is a private per-user directory for the agent socket and token.
func baseDir() (string, error) {
	if x := os.Getenv("XDG_RUNTIME_DIR"); x != "" {
		return filepath.Join(x, "kpenv"), nil
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("kpenv-%d", os.Getuid())), nil
}

// ensureDir creates the directory with mode 0700 (never chmod-ing an
// existing path) and then verifies it is really ours. Using Mkdir plus
// verification avoids following a pre-planted symlink.
func ensureDir(dir string) error {
	err := os.Mkdir(dir, 0o700)
	if errors.Is(err, os.ErrNotExist) {
		if err = os.MkdirAll(filepath.Dir(dir), 0o700); err == nil {
			err = os.Mkdir(dir, 0o700)
		}
	}
	if err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return verifyDir(dir)
}

// verifyDir refuses directories that are symlinks, owned by someone else, or
// accessible by group/others (protects against hijacking in shared /tmp).
func verifyDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("agent dir is not a directory (or is a symlink): " + dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return errors.New("agent dir not owned by current user: " + dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return errors.New("agent dir permissions too open: " + dir)
	}
	return nil
}

// acquireLock takes an exclusive, non-blocking lock on path. It is released
// by the returned func or automatically when the process exits.
func acquireLock(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

// lockMem / unlockMem keep secret bytes out of swap (best effort: failures,
// e.g. RLIMIT_MEMLOCK, are ignored).
func lockMem(b []byte) {
	if len(b) > 0 {
		_ = syscall.Mlock(b)
	}
}

func unlockMem(b []byte) {
	if len(b) > 0 {
		_ = syscall.Munlock(b)
	}
}

// detachAttr starts the agent in its own session, detached from the terminal.
func detachAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}

// harden disables core dumps so cached secrets cannot leak into a dump file.
func harden() {
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0})
}
