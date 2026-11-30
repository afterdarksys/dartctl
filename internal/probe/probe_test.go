package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRun(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(200)
		case "/redir":
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
		case "/slow":
			time.Sleep(2 * time.Second)
		default:
			w.WriteHeader(503)
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	got := Run(ctx, []Check{
		{"ok", srv.URL + "/ok"},
		{"redir", srv.URL + "/redir"},
		{"down", srv.URL + "/down"},
		{"slow", srv.URL + "/slow"},
	})
	want := []struct {
		ok   bool
		code int
	}{{true, 200}, {true, 302}, {false, 503}, {false, 0}}
	for i, w := range want {
		if got[i].OK != w.ok || got[i].Code != w.code {
			t.Errorf("%s: ok=%v code=%d err=%q, want ok=%v code=%d", got[i].Name, got[i].OK, got[i].Code, got[i].Error, w.ok, w.code)
		}
	}
	if got[3].Error != "timed out" {
		t.Errorf("slow: error %q, want timed out", got[3].Error)
	}
}

func TestValidateRejects(t *testing.T) {
	for _, c := range []Check{
		{"plain", "http://example.com/"},
		{"creds", "https://user:pw@example.com/"},
		{"ftp", "ftp://example.com/"},
		{"nohost", "https:///x"},
		{"Bad Name", "https://example.com/"},
		{"", "https://example.com/"},
	} {
		if Validate(c) == nil {
			t.Errorf("%+v accepted", c)
		}
	}
	for _, c := range []Check{{"a", "https://example.com/-/health/ready/"}, {"local", "http://127.0.0.1:8080/"}, {"l6", "http://[::1]/"}} {
		if err := Validate(c); err != nil {
			t.Errorf("%+v rejected: %v", c, err)
		}
	}
}

func TestInvalidCheckNotFetched(t *testing.T) {
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()
	r := Run(context.Background(), []Check{{"x", "http://user:pw@" + srv.Listener.Addr().String() + "/"}})
	if r[0].OK || hit {
		t.Fatalf("credentialed URL was fetched: %+v", r[0])
	}
}

func TestRedact(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.example/h":              "https://a.example/h",
		"https://a.example/h?token=s3cret": "https://a.example/h?…",
		"https://a.example/h#token=s3cret": "https://a.example/h?…",
		"https://a.example/h?x=1#frag":     "https://a.example/h?…",
	} {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}
