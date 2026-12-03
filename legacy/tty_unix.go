//go:build unix

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
)

// promptPassword reads a line without echo from the controlling terminal.
// If interrupted (Ctrl-C, SIGTERM, SIGHUP) the terminal echo is restored
// before exiting, so the user's shell is not left silently without echo.
func promptPassword(db string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", fmt.Errorf("no TTY: set KPENV_PASSWORD")
	}
	defer tty.Close()
	fmt.Fprintf(tty, "Password for %s: ", db)

	var once sync.Once
	restore := func() {
		once.Do(func() {
			on := exec.Command("stty", "echo")
			on.Stdin = tty
			_ = on.Run()
			fmt.Fprintln(tty)
		})
	}
	off := exec.Command("stty", "-echo")
	off.Stdin = tty
	_ = off.Run()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		select {
		case <-sig:
			restore()
			os.Exit(130)
		case <-done:
		}
	}()
	defer func() {
		signal.Stop(sig)
		close(done)
		restore()
	}()

	line, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
