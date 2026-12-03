package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// EnvVar is one KEY=VALUE entry from an env file.
type EnvVar struct {
	Key   string
	Value string
}

// parseEnv parses dotenv-style content: comments, blank lines, optional
// `export` prefix, and single/double quoted values.
func parseEnv(content string) ([]EnvVar, error) {
	var out []EnvVar
	sc := bufio.NewScanner(strings.NewReader(content))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		i := strings.IndexByte(line, '=')
		if i <= 0 {
			return nil, fmt.Errorf("line %d: expected KEY=VALUE", n)
		}
		key := strings.TrimSpace(line[:i])
		val := strings.TrimSpace(line[i+1:])
		if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') && val[len(val)-1] == val[0] {
			val = val[1 : len(val)-1]
		} else if j := strings.Index(val, " #"); j >= 0 {
			val = strings.TrimSpace(val[:j])
		}
		out = append(out, EnvVar{key, val})
	}
	return out, sc.Err()
}

func readEnvFile(path string) ([]EnvVar, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseEnv(string(b))
}
