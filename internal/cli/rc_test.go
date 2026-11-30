package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const rcTok = "dnt_from_rc_0123456789abcdef"

func writeRC(t *testing.T, body string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), ".dartctlrc")
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func rcEnv(vars map[string]string) *env {
	return &env{out: &bytes.Buffer{}, errw: &bytes.Buffer{}, getenv: func(k string) string { return vars[k] }}
}

func TestRCSuppliesTokenAPIAndJSON(t *testing.T) {
	p := writeRC(t, "# comment\napi_key = \""+rcTok+"\"\napi = https://example.test/v1\njson = true\n", 0o600)
	e := rcEnv(map[string]string{"DARTCTLRC": p})
	if err := e.loadRC(); err != nil {
		t.Fatal(err)
	}
	tok, src, err := e.token()
	if err != nil || tok != rcTok || src != "rc api_key" {
		t.Fatalf("token = %q from %q, err %v", tok, src, err)
	}
	if e.effectiveAPI() != "https://example.test/v1" || !e.rc.json {
		t.Fatalf("api %q json %v", e.effectiveAPI(), e.rc.json)
	}
}

func TestRCTokenFile(t *testing.T) {
	tf := filepath.Join(t.TempDir(), "tok")
	os.WriteFile(tf, []byte(rcTok), 0o600)
	p := writeRC(t, "token_file = "+tf+"\n", 0o600)
	e := rcEnv(map[string]string{"DARTCTLRC": p})
	if err := e.loadRC(); err != nil {
		t.Fatal(err)
	}
	if tok, _, err := e.token(); err != nil || tok != rcTok {
		t.Fatalf("token %q err %v", tok, err)
	}
}

func TestFlagsAndEnvBeatRC(t *testing.T) {
	p := writeRC(t, "api_key = "+rcTok+"\napi = https://rc.test/v1\n", 0o600)
	e := rcEnv(map[string]string{"DARTCTLRC": p, "DARTNODE_TOKEN": "dnt_from_env_0123456789"})
	if err := e.loadRC(); err != nil {
		t.Fatal(err)
	}
	if tok, _, _ := e.token(); tok != "dnt_from_env_0123456789" {
		t.Fatalf("rc beat $DARTNODE_TOKEN: %q", tok)
	}
	tf := filepath.Join(t.TempDir(), "tok")
	os.WriteFile(tf, []byte("dnt_from_flag_0123456789"), 0o600)
	e.tokenFile = tf
	if tok, _, _ := e.token(); tok != "dnt_from_flag_0123456789" {
		t.Fatalf("rc/env beat --token-file: %q", tok)
	}
	e.apiBase = "https://flag.test/v1"
	if e.effectiveAPI() != "https://flag.test/v1" {
		t.Fatal("rc api beat --api")
	}
}

func TestRCRefusesReadableByOthers(t *testing.T) {
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604, 0o660} {
		p := writeRC(t, "api_key = "+rcTok+"\n", mode)
		e := rcEnv(map[string]string{"DARTCTLRC": p})
		err := e.loadRC()
		if err == nil {
			t.Fatalf("mode %04o accepted", mode)
		}
		if strings.Contains(err.Error(), rcTok) {
			t.Fatalf("error leaks token: %v", err)
		}
	}
}

func TestRCRejectsBadContent(t *testing.T) {
	cases := map[string]string{
		"unknown key":     "api_kye = " + rcTok + "\n",
		"duplicate":       "api = https://a.test\napi = https://b.test\n",
		"key and file":    "api_key = " + rcTok + "\ntoken_file = /tmp/x\n",
		"api_key + token": "api_key = " + rcTok + "\ntoken = " + rcTok + "\n",
		"empty key":       "api_key =\n",
		"no equals":       "api_key " + rcTok + "\n",
		"bad json":        "json = maybe\n",
		"oversized":       "# " + strings.Repeat("x", 17*1024) + "\n",
	}
	for name, body := range cases {
		p := writeRC(t, body, 0o600)
		e := rcEnv(map[string]string{"DARTCTLRC": p})
		err := e.loadRC()
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), rcTok) {
			t.Errorf("%s: error leaks token: %v", name, err)
		}
	}
}

func TestRCMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	// The default ~/.dartctlrc is optional.
	if err := rcEnv(nil).loadRC(); err != nil {
		t.Fatalf("missing default rc: %v", err)
	}
	// A named one is not.
	if err := rcEnv(map[string]string{"DARTCTLRC": filepath.Join(home, "nope")}).loadRC(); err == nil {
		t.Fatal("missing $DARTCTLRC accepted")
	}
	e := rcEnv(nil)
	e.rcFile = filepath.Join(home, "nope")
	if err := e.loadRC(); err == nil {
		t.Fatal("missing --rc accepted")
	}
}

func TestRCSymlinkRefused(t *testing.T) {
	real := writeRC(t, "api_key = "+rcTok+"\n", 0o600)
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.Symlink(real, filepath.Join(home, ".dartctlrc")); err != nil {
		t.Skip(err)
	}
	// secretfile.Read follows the link to a mode-600 regular file, which is
	// fine; but a link to a world-readable file must still fail.
	os.Chmod(real, 0o644)
	if err := rcEnv(nil).loadRC(); err == nil {
		t.Fatal("symlink to world-readable rc accepted")
	}
}

func TestNoRC(t *testing.T) {
	p := writeRC(t, "api_key = "+rcTok+"\n", 0o644) // would be refused if read
	e := rcEnv(map[string]string{"DARTCTLRC": p})
	e.noRC = true
	if err := e.loadRC(); err != nil || e.rc != nil {
		t.Fatalf("--no-rc still read the rc: %v", err)
	}
}

func TestConfigNeverPrintsToken(t *testing.T) {
	p := writeRC(t, "api_key = "+rcTok+"\n", 0o600)
	var out bytes.Buffer
	e := &env{out: &out, errw: &bytes.Buffer{}, getenv: func(k string) string {
		if k == "DARTCTLRC" {
			return p
		}
		return ""
	}}
	if err := e.loadRC(); err != nil {
		t.Fatal(err)
	}
	if err := e.showConfig(); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if strings.Contains(s, rcTok) || strings.Contains(s, "0123456789abcdef") {
		t.Fatalf("config printed the token:\n%s", s)
	}
	if !strings.Contains(s, fingerprint(rcTok)) || !strings.Contains(s, "rc api_key") {
		t.Fatalf("config missing fingerprint/source:\n%s", s)
	}
}

func TestMainRejectsBadRC(t *testing.T) {
	p := writeRC(t, "api_key = "+rcTok+"\n", 0o644)
	t.Setenv("DARTCTLRC", p)
	var out, errw bytes.Buffer
	if code := Main([]string{"config"}, &out, &errw); code != 2 {
		t.Fatalf("exit %d, want 2 (stderr %q)", code, errw.String())
	}
	if strings.Contains(errw.String(), rcTok) {
		t.Fatal("stderr leaks token")
	}
	// help still works with a broken rc.
	if code := Main([]string{"help"}, &out, &errw); code != 0 {
		t.Fatalf("help exit %d", code)
	}
}
