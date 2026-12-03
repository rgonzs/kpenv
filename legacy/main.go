package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const usage = `kpenv - KeePassXC kp:// references in .env files

Usage:
  kpenv run    [--env-file .env] [options] -- command [args...]
  kpenv inject -i template [-o output] [options]
  kpenv read   [options] kp://Group/Entry[/attribute]

  kpenv config set-db <path> | set-cache <duration|off> | show
  kpenv cache clear | status

Cache (optional, off by default; never stores the master password):
  --cache             keep resolved secrets in a background agent (sliding TTL)
  --no-cache          disable it for this run
  --cache-ttl 15m     renewed each time a secret is used
  --cache-max 8h      absolute lifetime, never extended

Common options:
  --db path.kdbx      (or KPENV_DB, or ~/.config/kpenv/config)
  --key-file path     (or KPENV_KEYFILE)
Password: prompt, or KPENV_PASSWORD.
`

type common struct {
	db, keyfile        *string
	cache, noCache     *bool
	cacheTTL, cacheMax *time.Duration
}

func addCommon(fs *flag.FlagSet) common {
	db, _ := defaultDB()
	ttl, max, on := cacheDefaults()
	return common{
		db:       fs.String("db", db, ".kdbx database (default: KPENV_DB or config file)"),
		keyfile:  fs.String("key-file", os.Getenv("KPENV_KEYFILE"), "key file"),
		cache:    fs.Bool("cache", on, "cache resolved secrets in a background agent"),
		noCache:  fs.Bool("no-cache", false, "disable the cache for this run"),
		cacheTTL: fs.Duration("cache-ttl", ttl, "cache TTL, renewed on each use"),
		cacheMax: fs.Duration("cache-max", max, "absolute cache lifetime"),
	}
}

func (c common) resolver() (Secrets, error) {
	if *c.db == "" {
		return nil, errors.New("missing database: use --db, KPENV_DB, or `kpenv config set-db <path>`")
	}
	cli, err := exec.LookPath("keepassxc-cli")
	if err != nil {
		return nil, errors.New("keepassxc-cli not found in PATH")
	}
	direct := &lazyResolver{cli: cli, db: *c.db, keyfile: *c.keyfile}
	if !*c.cache || *c.noCache {
		return direct, nil
	}
	if *c.cacheTTL <= 0 || *c.cacheMax <= 0 {
		return nil, errors.New("--cache-ttl and --cache-max must be positive")
	}
	fp, err := dbFingerprint(*c.db)
	if err != nil {
		return nil, err
	}
	ac, err := ensureAgent()
	if err != nil {
		fmt.Fprintln(os.Stderr, "kpenv: warning: cache unavailable:", err)
		return direct, nil
	}
	return &cachedSecrets{ac: ac, inner: direct, fp: fp, ttl: *c.cacheTTL, max: *c.cacheMax}, nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "kpenv:", err)
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		cmdRun(os.Args[2:])
	case "inject":
		cmdInject(os.Args[2:])
	case "read":
		cmdRead(os.Args[2:])
	case "config":
		cmdConfig(os.Args[2:])
	case "cache":
		cmdCache(os.Args[2:])
	case "agent": // internal: started on demand by --cache
		cmdAgent(os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func cmdRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	envFile := fs.String("env-file", ".env", ".env file")
	c := addCommon(fs)
	fs.Parse(args)
	child := fs.Args()
	if len(child) == 0 {
		fail(errors.New("missing command after --"))
	}
	vars, err := readEnvFile(*envFile)
	if err != nil {
		fail(err)
	}
	needs := false
	for _, v := range vars {
		if refRe.MatchString(v.Value) {
			needs = true
		}
	}
	env := cleanEnv(os.Environ())
	var r Secrets
	if needs {
		if r, err = c.resolver(); err != nil {
			fail(err)
		}
	}
	for _, v := range vars {
		val := v.Value
		if r != nil {
			if val, err = r.ReplaceAll(val); err != nil {
				fail(err)
			}
		}
		env = append(env, v.Key+"="+val)
	}
	cmd := exec.Command(child[0], child[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		fail(err)
	}
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for s := range sig {
			_ = cmd.Process.Signal(s)
		}
	}()
	if err := cmd.Wait(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		fail(err)
	}
}

func cmdInject(args []string) {
	fs := flag.NewFlagSet("inject", flag.ExitOnError)
	in := fs.String("i", "", "input template (default: stdin)")
	out := fs.String("o", "", "output file (default: stdout)")
	c := addCommon(fs)
	fs.Parse(args)
	var data []byte
	var err error
	if *in == "" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(*in)
	}
	if err != nil {
		fail(err)
	}
	text := string(data)
	if refRe.MatchString(text) {
		r, err := c.resolver()
		if err != nil {
			fail(err)
		}
		if text, err = r.ReplaceAll(text); err != nil {
			fail(err)
		}
	}
	if *out == "" {
		fmt.Print(text)
		return
	}
	if err := writeFileAtomic(*out, []byte(text), 0o600); err != nil {
		fail(err)
	}
}

func cmdRead(args []string) {
	fs := flag.NewFlagSet("read", flag.ExitOnError)
	c := addCommon(fs)
	fs.Parse(args)
	if fs.NArg() != 1 || !strings.HasPrefix(fs.Arg(0), "kp://") {
		fail(errors.New("usage: kpenv read kp://Group/Entry[/attribute]"))
	}
	r, err := c.resolver()
	if err != nil {
		fail(err)
	}
	v, err := r.Resolve(fs.Arg(0))
	if err != nil {
		fail(err)
	}
	fmt.Println(v)
}
