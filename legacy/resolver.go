package main

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

// refRe matches kp://Group/Entry[/attribute]. Stops at whitespace, quotes,
// and template/shell delimiters.
var refRe = regexp.MustCompile(`\{\{\s*kp://[^}]*?\s*\}\}|kp://[^\s"'` + "`" + `{}$]+`)

var stdAttrs = map[string]string{
	"password": "Password", "username": "UserName", "url": "URL", "notes": "Notes", "title": "Title",
}

// Resolver reads secrets through keepassxc-cli, caching per reference.
type Resolver struct {
	CLI      string // path to keepassxc-cli
	DB       string
	KeyFile  string
	Password string
	cache    map[string]string
}

func NewResolver(cli, db, keyfile, password string) *Resolver {
	return &Resolver{CLI: cli, DB: db, KeyFile: keyfile, Password: password, cache: map[string]string{}}
}

// splitRef turns kp://A/B/Entry/attr into entry path "A/B/Entry" and attribute.
// The last segment is the attribute when it is a standard attribute name;
// otherwise it is treated as part of the entry path with attribute "password".
// Use a trailing "?attr=Name" to force a custom attribute.
func splitRef(ref string) (entry, attr string, err error) {
	if !strings.HasPrefix(ref, "kp://") {
		return "", "", fmt.Errorf("not a kp:// reference: %q", ref)
	}
	p := strings.TrimPrefix(ref, "kp://")
	if i := strings.Index(p, "?attr="); i >= 0 {
		attr = p[i+len("?attr="):]
		p = p[:i]
		return strings.Trim(p, "/"), attr, nil
	}
	p = strings.Trim(p, "/")
	if p == "" {
		return "", "", fmt.Errorf("empty reference: %s", ref)
	}
	if i := strings.LastIndex(p, "/"); i > 0 {
		last := strings.ToLower(p[i+1:])
		if _, ok := stdAttrs[last]; ok {
			return p[:i], p[i+1:], nil
		}
	}
	return p, "password", nil
}

// Secrets resolves kp:// references; implemented by Resolver (direct
// keepassxc-cli calls) and AgentClient (via the background agent).
type Secrets interface {
	Resolve(ref string) (string, error)
	ReplaceAll(s string) (string, error)
}

// run executes `keepassxc-cli <sub> <opts...> -- <positional...>` with the
// master password on stdin. Options (including -k) always come before "--",
// so database/entry values starting with "-" can never be parsed as options.
func (r *Resolver) run(sub string, opts []string, positional ...string) (string, error) {
	args := append([]string{sub}, opts...)
	if r.KeyFile != "" {
		args = append(args, "-k", r.KeyFile)
	}
	args = append(args, "--")
	args = append(args, positional...)
	cmd := exec.Command(r.CLI, args...)
	cmd.Stdin = strings.NewReader(r.Password + "\n")
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = "invalid credentials or database inaccessible"
		}
		return "", errors.New(msg)
	}
	return out.String(), nil
}

// Verify checks that the password (and key file) open the database.
func (r *Resolver) Verify() error {
	_, err := r.run("ls", []string{"-q"}, r.DB)
	return err
}

// validRefPart rejects values that could not be a real group/entry/attribute
// name and would only be useful for smuggling control characters.
func validRefPart(s string) bool {
	return s != "" && !strings.ContainsAny(s, "\x00\r\n")
}

func (r *Resolver) Resolve(ref string) (string, error) {
	if v, ok := r.cache[ref]; ok {
		return v, nil
	}
	entry, attr, err := splitRef(ref)
	if err != nil {
		return "", err
	}
	if !validRefPart(entry) || !validRefPart(attr) {
		return "", fmt.Errorf("invalid reference: %q", ref)
	}
	if std, ok := stdAttrs[strings.ToLower(attr)]; ok {
		attr = std
	}
	out, err := r.run("show", []string{"-q", "-s", "-a", attr}, r.DB, entry)
	if err != nil {
		return "", fmt.Errorf("could not resolve %s: %w", ref, err)
	}
	v := strings.TrimSuffix(out, "\n")
	r.cache[ref] = v
	return v, nil
}

// ReplaceAll substitutes every kp:// reference found in s.
func (r *Resolver) ReplaceAll(s string) (string, error) {
	return replaceRefs(s, r.Resolve)
}

func replaceRefs(s string, resolve func(string) (string, error)) (string, error) {
	var firstErr error
	res := refRe.ReplaceAllStringFunc(s, func(ref string) string {
		v, err := resolve(strings.TrimSpace(strings.Trim(ref, "{}")))
		if err != nil && firstErr == nil {
			firstErr = err
		}
		return v
	})
	return res, firstErr
}
