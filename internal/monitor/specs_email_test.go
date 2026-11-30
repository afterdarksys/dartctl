package monitor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/afterdarksys/dartctl/internal/probe"
)

// specAPI serves one instance whose RAM can be changed between passes.
func specAPI(t *testing.T, ramMB *int, mu *sync.Mutex) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ram := *ramMB
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/compute":
			fmt.Fprintf(w, `{"success":true,"data":{"services":[
				{"id":28075,"hostname":"apps","status":"running","service_status":"active","cpu":{"cores":12},"memory":{"total_mb":%d},"disk_gb":500}],
				"pagination":{"page":1,"total_pages":1}}}`, ram)
		case "/v1/billing/invoices":
			fmt.Fprint(w, `{"success":true,"data":{"invoices":[],"pagination":{"page":1,"total_pages":1}}}`)
		case "/v1/billing/balance":
			fmt.Fprint(w, `{"success":true,"data":{"balance":-50,"currency":"USD"}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func specCfg(t *testing.T, srv *httptest.Server, ex Expect) (*Config, *Store) {
	dir := t.TempDir()
	tok := filepath.Join(dir, "tok")
	if err := os.WriteFile(tok, []byte("dnt_spec_test_token_0123"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := OpenStore(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &Config{APIBase: srv.URL + "/v1", TokenFile: tok, StateDir: dir, Expect: ex}, st
}

func TestTrackSpecsAlertsOnShrinkUntilAccepted(t *testing.T) {
	var mu sync.Mutex
	ram := 64 * 1024
	srv := specAPI(t, &ram, &mu)
	cfg, st := specCfg(t, srv, Expect{TrackSpecs: true})
	sink := &memSink{}
	d := &Dispatcher{Log: func(string, ...any) {}}
	d.Add(sink, Info)
	ctx := context.Background()
	now := time.Now()

	// First pass records the baseline, raises nothing.
	if open, err := CheckOnce(ctx, cfg, d, st, now); err != nil || len(open) != 0 {
		t.Fatalf("first pass: %v %v", open, err)
	}
	base, _ := st.Specs()
	if base["apps"].RAMGB != 64 {
		t.Fatalf("baseline not recorded: %+v", base)
	}

	// 64G -> 48G is a critical spec finding, and it stays open.
	mu.Lock()
	ram = 48 * 1024
	mu.Unlock()
	for i := 0; i < 2; i++ {
		open, err := CheckOnce(ctx, cfg, d, st, now.Add(time.Duration(i+1)*time.Minute))
		if err != nil || len(open) != 1 || open[0].Key != "spec:apps" || open[0].Severity != Critical {
			t.Fatalf("pass %d: %+v %v", i, open, err)
		}
		if !strings.Contains(open[0].Title, "ram 64G -> 48G") {
			t.Fatalf("title %q", open[0].Title)
		}
	}
	if base, _ := st.Specs(); base["apps"].RAMGB != 64 {
		t.Fatal("a changed size silently replaced the baseline")
	}
	if len(sink.got) != 1 {
		t.Fatalf("want one alert for the change, got %d", len(sink.got))
	}

	// accept-specs adopts 48G; the finding resolves.
	if _, err := AcceptSpecs(ctx, cfg, st); err != nil {
		t.Fatal(err)
	}
	if open, _ := CheckOnce(ctx, cfg, d, st, now.Add(time.Hour)); len(open) != 0 {
		t.Fatalf("still open after accept: %+v", open)
	}
	if last := sink.got[len(sink.got)-1]; !last.Resolved || last.Key != "spec:apps" {
		t.Fatalf("no resolved notice: %+v", last)
	}
}

func TestPinnedSpecs(t *testing.T) {
	var mu sync.Mutex
	ram := 48 * 1024
	srv := specAPI(t, &ram, &mu)
	cfg, _ := specCfg(t, srv, Expect{})
	c, _ := cfg.Client()
	cases := []struct {
		pin  Spec
		want Severity
		open bool
	}{
		{Spec{RAMGB: 64}, Critical, true},                 // shrank
		{Spec{RAMGB: 32}, Warning, true},                  // grew
		{Spec{CPU: 12, RAMGB: 48, DiskGB: 500}, 0, false}, // matches
		{Spec{DiskGB: 500}, 0, false},                     // only disk pinned
	}
	for _, tc := range cases {
		got, _, _ := Reconcile(context.Background(), c, Expect{Specs: map[string]Spec{"apps": tc.pin}}, nil, time.Now())
		if (len(got) == 1) != tc.open || (tc.open && got[0].Severity != tc.want) {
			t.Errorf("pin %+v: got %+v", tc.pin, got)
		}
	}
}

func TestSpecsNotJudgedWhenAPIDown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	cfg, _ := specCfg(t, srv, Expect{})
	c, _ := cfg.Client()
	_, unevaluated, observed := Reconcile(context.Background(), c, Expect{TrackSpecs: true}, map[string]Spec{"apps": {RAMGB: 64}}, time.Now())
	if observed != nil {
		t.Fatal("observed sizes reported from a failed listing")
	}
	if !hasAnyPrefix("spec:apps", unevaluated) {
		t.Fatalf("spec findings would be falsely resolved: %v", unevaluated)
	}
}

func TestHealthCheckFinding(t *testing.T) {
	var mu sync.Mutex
	ram := 64 * 1024
	srv := specAPI(t, &ram, &mu)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer down.Close()
	cfg, _ := specCfg(t, srv, Expect{})
	c, _ := cfg.Client()
	got, _, _ := Reconcile(context.Background(), c, Expect{Checks: []probe.Check{{Name: "authentik", URL: down.URL + "/-/health/ready/"}}}, nil, time.Now())
	if len(got) != 1 || got[0].Key != "check:authentik" || got[0].Severity != Critical || !strings.Contains(got[0].Title, "HTTP 503") {
		t.Fatalf("got %+v", got)
	}
}

func TestLoadConfigRejectsBadChecks(t *testing.T) {
	dir := t.TempDir()
	for name, checks := range map[string]string{
		"http":      `[{"name":"a","url":"http://example.com/"}]`,
		"creds":     `[{"name":"a","url":"https://u:p@example.com/"}]`,
		"duplicate": `[{"name":"a","url":"https://example.com/"},{"name":"a","url":"https://example.org/"}]`,
	} {
		p := filepath.Join(dir, name+".json")
		os.WriteFile(p, []byte(`{"token_file":"/x","state_dir":"/y","expect":{"checks":`+checks+`}}`), 0o600)
		if _, err := LoadConfig(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// fakeSMTP runs one SMTP session on loopback. starttls controls whether
// STARTTLS is advertised (it is never actually negotiated here).
func fakeSMTP(t *testing.T, starttls bool) (addr string, got chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got = make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(conn)
		say := func(s string) { fmt.Fprintf(conn, "%s\r\n", s) }
		say("220 fake ESMTP")
		var data strings.Builder
		var envelope []string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				if starttls {
					say("250-fake\r\n250 STARTTLS")
				} else {
					say("250 fake")
				}
			case strings.HasPrefix(cmd, "MAIL"), strings.HasPrefix(cmd, "RCPT"):
				envelope = append(envelope, strings.TrimSpace(line))
				say("250 ok")
			case cmd == "DATA":
				say("354 go")
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if l == ".\r\n" {
						break
					}
					data.WriteString(l)
				}
				say("250 queued")
			case cmd == "QUIT":
				say("221 bye")
				got <- strings.Join(envelope, "\n") + "\n--\n" + data.String()
				return
			default:
				say("502 no")
			}
		}
	}()
	return ln.Addr().String(), got
}

func TestEmailSinkLoopbackDelivery(t *testing.T) {
	addr, got := fakeSMTP(t, false)
	host, port, _ := net.SplitHostPort(addr)
	var p int
	fmt.Sscan(port, &p)
	s, _, err := BuildSink(SinkConfig{Type: "email", SMTPHost: host, SMTPPort: p, TLS: "none", From: "dartctl <alerts@example.com>", To: []string{"ops@example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	a := Alert{Key: "host:apps:power", Severity: Critical, Title: "DartNode instance apps is stopped\r\nBcc: evil@example.com", Detail: "service_id=28075", Source: "reconcile", Time: time.Now()}
	if err := s.Send(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	msg := <-got
	split := strings.Index(msg, "\r\n\r\n")
	headers := msg[:split]
	body, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(msg[split+4:])))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"MAIL FROM:<alerts@example.com>", "RCPT TO:<ops@example.com>", "Subject: [dartctl CRITICAL] DartNode instance apps is stopped", "Auto-Submitted: auto-generated"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message missing %q:\n%s", want, msg)
		}
	}
	if !strings.Contains(string(body), "service_id=28075") {
		t.Errorf("decoded body missing detail:\n%s", body)
	}
	if strings.Contains(headers, "\r\nBcc:") {
		t.Fatalf("title injected a header:\n%s", headers)
	}
}

func TestEmailSinkRefusesCleartextWithoutSTARTTLS(t *testing.T) {
	addr, _ := fakeSMTP(t, false)
	host, port, _ := net.SplitHostPort(addr)
	var p int
	fmt.Sscan(port, &p)
	// starttls (the default) against a server that does not offer it.
	s, _, err := BuildSink(SinkConfig{Type: "email", SMTPHost: host, SMTPPort: p, From: "a@example.com", To: []string{"b@example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	err = s.Send(context.Background(), Alert{Title: "x", Time: time.Now()})
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("sent without TLS: %v", err)
	}
}

func TestEmailSinkConfigRejects(t *testing.T) {
	dir := t.TempDir()
	loose := filepath.Join(dir, "pw")
	os.WriteFile(loose, []byte("hunter2"), 0o644)
	os.Chmod(loose, 0o644)
	base := SinkConfig{Type: "email", SMTPHost: "smtp.example.com", From: "a@example.com", To: []string{"b@example.com"}}
	cases := map[string]func(*SinkConfig){
		"cleartext to remote":   func(c *SinkConfig) { c.TLS = "none" },
		"unknown tls":           func(c *SinkConfig) { c.TLS = "ssl3" },
		"injected from":         func(c *SinkConfig) { c.From = "a@example.com\r\nBcc: x@example.com" },
		"injected to":           func(c *SinkConfig) { c.To = []string{"b@example.com\nBcc: x@example.com"} },
		"no recipients":         func(c *SinkConfig) { c.To = nil },
		"bad host":              func(c *SinkConfig) { c.SMTPHost = "smtp.example.com/evil" },
		"user without password": func(c *SinkConfig) { c.Username = "u" },
		"readable password":     func(c *SinkConfig) { c.Username, c.PasswordFile = "u", loose },
		"bad port":              func(c *SinkConfig) { c.SMTPPort = 70000 },
	}
	for name, mut := range cases {
		c := base
		c.To = append([]string(nil), base.To...)
		mut(&c)
		if _, _, err := BuildSink(c); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: error leaks password", name)
		}
	}
}

func TestExampleConfigLoads(t *testing.T) {
	c, err := LoadConfig("../../examples/monitor.json")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Expect.TrackSpecs || len(c.Expect.Checks) == 0 || c.Sinks[len(c.Sinks)-1].Type != "email" {
		t.Fatalf("example lost new fields: %+v", c.Expect)
	}
}

func TestEmailMessageLineLimits(t *testing.T) {
	s := &emailSink{from: &mail.Address{Address: "a@example.com"}}
	for i := 0; i < 20; i++ {
		s.to = append(s.to, &mail.Address{Address: fmt.Sprintf("ops%02d@example.com", i)})
	}
	long := strings.Repeat("x", 5000)
	msg := string(s.message(Alert{Title: "t", Detail: "a\r\nb\rc " + long, Time: time.Now()}))
	for _, line := range strings.Split(msg, "\r\n") {
		if len(line) > 998 {
			t.Fatalf("line of %d bytes", len(line))
		}
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("bare CR/LF inside a line: %q", clip(line, 60))
		}
	}
	if !strings.Contains(msg, "To: <ops00@example.com>,\r\n <ops01@example.com>") {
		t.Fatal("To header not folded")
	}
}

func TestAcceptRequestWhileServeHoldsLock(t *testing.T) {
	var mu sync.Mutex
	ram := 64 * 1024
	srv := specAPI(t, &ram, &mu)
	cfg, st := specCfg(t, srv, Expect{TrackSpecs: true})
	d := &Dispatcher{Log: func(string, ...any) {}}
	sink := &memSink{}
	d.Add(sink, Info)
	ctx := context.Background()
	CheckOnce(ctx, cfg, d, st, time.Now())
	mu.Lock()
	ram = 48 * 1024
	mu.Unlock()
	if open, _ := CheckOnce(ctx, cfg, d, st, time.Now()); len(open) != 1 {
		t.Fatalf("drift not raised: %+v", open)
	}
	// st is held (as serve would): a second open is busy, so ask instead.
	if _, err := OpenStore(cfg.StateDir + "/state"); !errors.Is(err, ErrStoreBusy) {
		t.Fatalf("second open: %v, want ErrStoreBusy", err)
	}
	if err := RequestAcceptSpecs(cfg.StateDir + "/state"); err != nil {
		t.Fatal(err)
	}
	if open, err := CheckOnce(ctx, cfg, d, st, time.Now()); err != nil || len(open) != 0 {
		t.Fatalf("request not honored: %+v %v", open, err)
	}
	if base, _ := st.Specs(); base["apps"].RAMMB != 48*1024 {
		t.Fatalf("baseline %+v", base)
	}
	if st.acceptRequested() {
		t.Fatal("request file left behind")
	}
}

func TestSubGBShrinkDetected(t *testing.T) {
	changes, shrank := specDrift(Spec{RAMMB: 1536}, Spec{RAMMB: 1024, RAMGB: 1})
	if len(changes) != 1 || !shrank || !strings.Contains(changes[0], "1536M -> 1G") {
		t.Fatalf("%v %v", changes, shrank)
	}
}

func TestNullBaselineFileIsEmpty(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := atomicWrite(filepath.Join(st.dir, "specs.json"), []byte("null")); err != nil {
		t.Fatal(err)
	}
	m, err := st.Specs()
	if err != nil || m == nil {
		t.Fatalf("%v %v", m, err)
	}
	m["x"] = Spec{} // must not panic
}

func TestCheckAlertRedactsQuery(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }))
	defer down.Close()
	var mu sync.Mutex
	ram := 1024
	srv := specAPI(t, &ram, &mu)
	cfg, _ := specCfg(t, srv, Expect{})
	c, _ := cfg.Client()
	got, _, _ := Reconcile(context.Background(), c, Expect{Checks: []probe.Check{{Name: "h", URL: down.URL + "/h?token=s3cret"}}}, nil, time.Now())
	if len(got) != 1 || strings.Contains(got[0].Detail, "s3cret") {
		t.Fatalf("query leaked: %+v", got)
	}
}

func TestDuplicateLiveHostnameIsOneWarning(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/compute" {
			fmt.Fprint(w, `{"success":true,"data":{"invoices":[],"balance":-5,"pagination":{"page":1,"total_pages":1}}}`)
			return
		}
		fmt.Fprint(w, `{"success":true,"data":{"services":[
			{"id":1,"hostname":"web","status":"running","service_status":"active","cpu":{"cores":2},"memory":{"total_mb":2048},"disk_gb":40},
			{"id":2,"hostname":"web","status":"running","service_status":"active","cpu":{"cores":8},"memory":{"total_mb":16384},"disk_gb":200}],
			"pagination":{"page":1,"total_pages":1}}}`)
	}))
	defer srv.Close()
	cfg, st := specCfg(t, srv, Expect{TrackSpecs: true})
	d := &Dispatcher{Log: func(string, ...any) {}}
	d.Add(&memSink{}, Info)
	for i := 0; i < 2; i++ {
		open, err := CheckOnce(context.Background(), cfg, d, st, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for _, a := range open {
			keys = append(keys, a.Key)
		}
		if len(keys) != 1 || keys[0] != "spec:web:duplicate" {
			t.Fatalf("pass %d: %v", i, keys)
		}
	}
	if base, _ := st.Specs(); len(base) != 0 {
		t.Fatalf("a shared hostname was given a baseline: %+v", base)
	}
	if m, err := AcceptSpecs(context.Background(), cfg, st); err != nil || len(m) != 0 {
		t.Fatalf("accept recorded a shared hostname: %+v %v", m, err)
	}
}
