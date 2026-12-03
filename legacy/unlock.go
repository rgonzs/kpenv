package main

import (
	"os"
	"strings"
)

// getPassword returns the master password from KPENV_PASSWORD or, failing
// that, an echo-less prompt on the terminal (see tty_*.go).
func getPassword(db string) (string, error) {
	if p := os.Getenv("KPENV_PASSWORD"); p != "" {
		return p, nil
	}
	return promptPassword(db)
}

// cleanEnv returns env without KPENV_PASSWORD, so the master password is
// never inherited by child processes (the command run by `kpenv run`, or the
// agent, which receives it over stdin instead).
func cleanEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, e := range env {
		if !strings.HasPrefix(e, "KPENV_PASSWORD=") {
			out = append(out, e)
		}
	}
	return out
}
