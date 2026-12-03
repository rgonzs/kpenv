package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// configPath returns the config file location: $KPENV_CONFIG if set,
// otherwise ~/.config/kpenv/config on every platform.
func configPath() (string, error) {
	if p := os.Getenv("KPENV_CONFIG"); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "kpenv", "config"), nil
}

// expandPath expands a leading ~ and environment variables.
func expandPath(p string) string {
	p = os.ExpandEnv(p)
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

// parseConfig reads `key = value` lines. Blank lines and lines starting
// with # are ignored; unknown keys are ignored to allow future options.
func parseConfig(content string) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(content))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", n)
		}
		out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return out, sc.Err()
}

// loadConfigMap reads the config file ("" file path on error). A missing
// file yields an empty map.
func loadConfigMap() (map[string]string, string, error) {
	file, err := configPath()
	if err != nil {
		return nil, "", err
	}
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, file, nil
	}
	if err != nil {
		return nil, file, err
	}
	m, err := parseConfig(string(b))
	if err != nil {
		return nil, file, fmt.Errorf("%s: %w", file, err)
	}
	return m, file, nil
}

// loadConfigDB returns the db path from the config file ("" if the file or
// key is absent) together with the file path it came from.
func loadConfigDB() (db, file string, err error) {
	m, file, err := loadConfigMap()
	if err != nil {
		return "", file, err
	}
	if v := m["db"]; v != "" {
		return expandPath(v), file, nil
	}
	return "", file, nil
}

const (
	defaultCacheTTL = 15 * time.Minute
	defaultCacheMax = 8 * time.Hour
)

// cacheDefaults reads `cache = <duration>` (enables caching with that sliding
// TTL) and `cache_max = <duration>` (absolute lifetime) from the config file.
func cacheDefaults() (ttl, max time.Duration, enabled bool) {
	ttl, max = defaultCacheTTL, defaultCacheMax
	m, _, err := loadConfigMap()
	if err != nil {
		return
	}
	parse := func(key string, dst *time.Duration) bool {
		v := m[key]
		if v == "" || v == "off" {
			return false
		}
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			fmt.Fprintf(os.Stderr, "kpenv: warning: invalid %s in config: %q\n", key, v)
			return false
		}
		*dst = d
		return true
	}
	enabled = parse("cache", &ttl)
	parse("cache_max", &max)
	return
}

// defaultDB applies precedence env > config file. The --db flag, handled by
// the caller, overrides both. The second result names the source.
func defaultDB() (string, string) {
	if v := os.Getenv("KPENV_DB"); v != "" {
		return v, "KPENV_DB"
	}
	v, file, err := loadConfigDB()
	if err != nil {
		fmt.Fprintln(os.Stderr, "kpenv: warning:", err)
		return "", ""
	}
	if v != "" {
		return v, file
	}
	return "", ""
}

// setConfigKey sets key = value in the config file, preserving every other
// line (dir 0700, file 0600, written atomically). An empty value removes it.
func setConfigKey(key, value string) (string, error) {
	file, err := configPath()
	if err != nil {
		return "", err
	}
	var lines []string
	if b, err := os.ReadFile(file); err == nil {
		lines = strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var out []string
	replaced := false
	for _, l := range lines {
		k, _, ok := strings.Cut(strings.TrimSpace(l), "=")
		if ok && strings.TrimSpace(k) == key {
			if value != "" && !replaced {
				out = append(out, key+" = "+value)
			}
			replaced = true
			continue
		}
		if strings.TrimSpace(l) != "" || len(out) > 0 {
			out = append(out, l)
		}
	}
	if !replaced && value != "" {
		out = append(out, key+" = "+value)
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return "", err
	}
	data := ""
	if len(out) > 0 {
		data = strings.Join(out, "\n") + "\n"
	}
	if err := writeFileAtomic(file, []byte(data), 0o600); err != nil {
		return "", err
	}
	return file, nil
}

// saveDB stores the absolute database path in the config file.
func saveDB(db string) (string, error) {
	abs, err := filepath.Abs(expandPath(db))
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(abs); err != nil {
		return "", fmt.Errorf("database not accessible: %w", err)
	}
	return setConfigKey("db", abs)
}

func cmdConfig(args []string) {
	if len(args) == 0 {
		fail(errors.New("usage: kpenv config set-db <path> | set-cache <duration|off> | show"))
	}
	switch args[0] {
	case "set-db":
		if len(args) != 2 {
			fail(errors.New("usage: kpenv config set-db <path>"))
		}
		file, err := saveDB(args[1])
		if err != nil {
			fail(err)
		}
		fmt.Println("saved to", file)
	case "set-cache":
		if len(args) != 2 {
			fail(errors.New("usage: kpenv config set-cache <duration|off>"))
		}
		v := args[1]
		if v == "off" {
			v = ""
		} else if d, err := time.ParseDuration(v); err != nil || d <= 0 {
			fail(fmt.Errorf("invalid duration %q (examples: 15m, 1h)", v))
		}
		file, err := setConfigKey("cache", v)
		if err != nil {
			fail(err)
		}
		fmt.Println("saved to", file)
	case "show":
		if ttl, max, on := cacheDefaults(); on {
			fmt.Printf("cache: on (ttl %s, max %s)\n", ttl, max)
		} else {
			fmt.Println("cache: off (use --cache or `kpenv config set-cache 15m`)")
		}
		db, src := defaultDB()
		if db == "" {
			file, _ := configPath()
			fmt.Println("db: (not set)")
			fmt.Println("config file:", file)
			return
		}
		fmt.Println("db:", db)
		fmt.Println("source:", src)
	default:
		fail(fmt.Errorf("unknown config command %q", args[0]))
	}
}
