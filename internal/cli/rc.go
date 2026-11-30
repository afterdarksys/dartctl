package cli

// The rc file: ~/.dartctlrc (or $DARTCTLRC, or --rc FILE) holds defaults so
// dartctl works with no flags.
//
// Threats: the rc file may hold the API token, so it is read through
// secretfile.Read: it must be a regular file, mode 600, owned by the current
// user or root, and at most secretfile.MaxSize bytes, or dartctl refuses to run.
// An unknown or repeated key is an error rather than being ignored, so a typo
// cannot silently fall back to another account's token. Values are never
// echoed in errors. It does NOT protect against the file's owner or root
// reading the token.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/afterdarksys/dartctl/internal/probe"
	"github.com/afterdarksys/dartctl/internal/secretfile"
)

type rcConfig struct {
	path          string
	apiKey        string // inline token; never printed
	tokenFile     string
	api           string
	json          bool
	monitorConfig string
	aliases       map[string]int // alias.NAME = instance id
	checks        []probe.Check  // check.NAME = https URL, in file order
}

// rcPath picks the rc file. explicit is true when the user named one (--rc or
// $DARTCTLRC): a named file that is missing is an error, the default is optional.
func (e *env) rcPath() (path string, explicit bool, err error) {
	if e.rcFile != "" {
		return e.rcFile, true, nil
	}
	if p := e.getenv("DARTCTLRC"); p != "" {
		return p, true, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false, err
	}
	return filepath.Join(home, ".dartctlrc"), false, nil
}

// loadRC reads the rc file into e.rc unless --no-rc was given.
func (e *env) loadRC() error {
	if e.noRC {
		return nil
	}
	path, explicit, err := e.rcPath()
	if err != nil {
		return err
	}
	if !explicit {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	text, err := secretfile.Read(path)
	if err != nil {
		return fmt.Errorf("rc file: %w", err)
	}
	rc, err := parseRC(path, text)
	if err != nil {
		return err
	}
	e.rc = rc
	return nil
}

func parseRC(path, text string) (*rcConfig, error) {
	rc := &rcConfig{path: path, aliases: map[string]int{}}
	seen := map[string]bool{}
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: expected key = value", path, n+1)
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = unquote(strings.TrimSpace(v))
		if seen[k] {
			return nil, fmt.Errorf("%s:%d: %s is set twice", path, n+1, k)
		}
		seen[k] = true
		switch {
		case strings.HasPrefix(k, "alias."):
			name := strings.TrimPrefix(k, "alias.")
			if !aliasRE.MatchString(name) {
				return nil, fmt.Errorf("%s:%d: alias name %q must be letters, digits, . _ -", path, n+1, name)
			}
			id, err := strconv.Atoi(v)
			if err != nil || id <= 0 {
				return nil, fmt.Errorf("%s:%d: alias %s must be a positive instance id", path, n+1, name)
			}
			rc.aliases[name] = id
			continue
		case strings.HasPrefix(k, "check."):
			c := probe.Check{Name: strings.TrimPrefix(k, "check."), URL: v}
			if err := probe.Validate(c); err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, n+1, err)
			}
			rc.checks = append(rc.checks, c)
			continue
		}
		switch k {
		case "api_key", "token":
			if seen["api_key"] && seen["token"] {
				return nil, fmt.Errorf("%s:%d: set api_key or token, not both", path, n+1)
			}
			rc.apiKey = v
		case "token_file":
			rc.tokenFile = expandHome(v)
		case "api", "api_base":
			rc.api = v
		case "json":
			b, err := strconv.ParseBool(v)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: json must be true or false", path, n+1)
			}
			rc.json = b
		case "monitor_config":
			rc.monitorConfig = expandHome(v)
		default:
			return nil, fmt.Errorf("%s:%d: unknown key %q (known: api_key, token_file, api, json, monitor_config, alias.NAME, check.NAME)", path, n+1, k)
		}
	}
	if rc.apiKey != "" && rc.tokenFile != "" {
		return nil, fmt.Errorf("%s: set api_key or token_file, not both", path)
	}
	if (seen["api_key"] || seen["token"]) && rc.apiKey == "" {
		return nil, fmt.Errorf("%s: api_key is empty", path)
	}
	return rc, nil
}

var aliasRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

func unquote(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

// fingerprint identifies a token without revealing it.
func fingerprint(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return "sha256:" + hex.EncodeToString(sum[:])[:12]
}

// showConfig prints the effective settings and where each came from. The
// token itself is never printed, only its fingerprint.
func (e *env) showConfig() error {
	rcDesc := "none"
	if e.noRC {
		rcDesc = "disabled (--no-rc)"
	} else if e.rc != nil {
		rcDesc = e.rc.path
	} else if p, _, err := e.rcPath(); err == nil {
		rcDesc = p + " (not present)"
	}
	api := e.effectiveAPI()
	if api == "" {
		api = "https://api.dartnode.net/v1 (default)"
	}
	tok, src, err := e.token()
	tokDesc := src + " " + fingerprint(tok)
	if err != nil {
		tokDesc = "unavailable: " + err.Error()
	}
	mon := "-"
	if e.rc != nil && e.rc.monitorConfig != "" {
		mon = e.rc.monitorConfig
	}
	fmt.Fprintf(e.out, "rc file:         %s\napi:             %s\ntoken:           %s\njson:            %t\nmonitor config:  %s\n",
		rcDesc, api, tokDesc, e.jsonOut, mon)
	if e.rc != nil {
		names := make([]string, 0, len(e.rc.aliases))
		for n := range e.rc.aliases {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			fmt.Fprintf(e.out, "alias:           %s = %d\n", n, e.rc.aliases[n])
		}
		for _, c := range e.rc.checks {
			fmt.Fprintf(e.out, "check:           %s = %s\n", c.Name, probe.Redact(c.URL))
		}
	}
	return nil
}

func (e *env) effectiveAPI() string {
	if e.apiBase != "" {
		return e.apiBase
	}
	if e.rc != nil {
		return e.rc.api
	}
	return ""
}
