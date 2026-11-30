package monitor

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeSecret(t *testing.T, dir, name, v string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(v), mode); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, mode)
	return p
}

func TestNtfySend(t *testing.T) {
	type got struct {
		path, title, prio, tags, auth, body string
	}
	ch := make(chan got, 4)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- got{r.URL.Path, r.Header.Get("Title"), r.Header.Get("Priority"), r.Header.Get("Tags"), r.Header.Get("Authorization"), string(b)}
	}))
	defer srv.Close()
	old := sinkHTTP
	c := srv.Client()
	c.CheckRedirect = old.CheckRedirect
	sinkHTTP = c
	defer func() { sinkHTTP = old }()

	dir := t.TempDir()
	cfg := SinkConfig{Type: "ntfy", URLFile: writeSecret(t, dir, "url", srv.URL+"/dartctl-Xy7_topic\n", 0o600), TokenFile: writeSecret(t, dir, "tok", "tk_secret", 0o600)}
	s, _, err := BuildSink(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a := Alert{Key: "spec:apps", Severity: Critical, Title: "apps shrank\r\nX-Evil: 1", Detail: "service_id=28075 now 48G", Time: time.Now()}
	if err := s.Send(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	g := <-ch
	if g.path != "/dartctl-Xy7_topic" || g.prio != "5" || g.tags != "rotating_light" || g.auth != "Bearer tk_secret" {
		t.Fatalf("%+v", g)
	}
	if strings.ContainsAny(g.title, "\r\n") || !strings.HasPrefix(g.title, "[dartctl CRITICAL] apps shrank") {
		t.Fatalf("title %q", g.title)
	}
	if !strings.Contains(g.body, "service_id=28075") || !strings.Contains(g.body, "key: spec:apps") {
		t.Fatalf("body %q", g.body)
	}
	a.Resolved = true
	s.Send(context.Background(), a)
	if g := <-ch; g.prio != "2" || !strings.HasPrefix(g.title, "[dartctl RESOLVED]") {
		t.Fatalf("resolved: %+v", g)
	}
	a.Resolved, a.Severity, a.Title = false, Warning, "Grüße"
	s.Send(context.Background(), a)
	if g := <-ch; g.prio != "4" || !strings.HasPrefix(g.title, "=?utf-8?") {
		t.Fatalf("warning/non-ascii: %+v", g)
	}
}

func TestNtfyErrorsHideTopic(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(403) }))
	defer srv.Close()
	old := sinkHTTP
	sinkHTTP = srv.Client()
	defer func() { sinkHTTP = old }()
	dir := t.TempDir()
	s, _, err := BuildSink(SinkConfig{Type: "ntfy", URLFile: writeSecret(t, dir, "url", srv.URL+"/supersecrettopic", 0o600)})
	if err != nil {
		t.Fatal(err)
	}
	err = s.Send(context.Background(), Alert{Title: "x", Time: time.Now()})
	if err == nil || strings.Contains(err.Error(), "supersecrettopic") {
		t.Fatalf("err %v", err)
	}
	// A dead server: the url.Error must not carry the topic either.
	srv.Close()
	err = s.Send(context.Background(), Alert{Title: "x", Time: time.Now()})
	var nilErr error
	if errors.Is(err, nilErr) || strings.Contains(err.Error(), "supersecrettopic") {
		t.Fatalf("transport err leaks topic: %v", err)
	}
}

func TestNtfyConfigRejects(t *testing.T) {
	dir := t.TempDir()
	for name, u := range map[string]string{
		"http":      "http://ntfy.sh/topic",
		"query":     "https://ntfy.sh/topic?auth=x",
		"fragment":  "https://ntfy.sh/topic#x",
		"creds":     "https://u:p@ntfy.sh/topic",
		"no topic":  "https://ntfy.sh/",
		"two parts": "https://ntfy.sh/a/b",
		"bad chars": "https://ntfy.sh/to%20pic",
	} {
		if _, _, err := BuildSink(SinkConfig{Type: "ntfy", URLFile: writeSecret(t, dir, name, u, 0o600)}); err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), "ntfy.sh") {
			t.Errorf("%s: error echoes the URL: %v", name, err)
		}
	}
	if _, _, err := BuildSink(SinkConfig{Type: "ntfy", URLFile: writeSecret(t, dir, "loose", "https://ntfy.sh/topic", 0o644)}); err == nil {
		t.Error("world-readable url_file accepted")
	}
	if _, _, err := BuildSink(SinkConfig{Type: "ntfy", URLFile: writeSecret(t, dir, "ok", "https://ntfy.sh/topic", 0o600), TokenFile: writeSecret(t, dir, "looseTok", "tk", 0o644)}); err == nil {
		t.Error("world-readable token_file accepted")
	}
}
