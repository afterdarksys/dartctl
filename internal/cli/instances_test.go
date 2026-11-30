package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/afterdarksys/dartctl/internal/probe"
)

// fleet is a fake DartNode with a mutable power state per instance.
type fleet struct {
	mu        sync.Mutex
	power     map[int]string
	powerOnOK bool // false: accept "on" but never start (today's apps incident)
	posts     []string
	srv       *httptest.Server
}

var fleetHosts = map[int]string{28075: "apps.afterdarksys.com", 29426: "apps2.afterdarksys.com", 29429: "dr1.afterdarksys.com", 1: "web.a.example", 2: "web.b.example"}

func newFleet(t *testing.T) *fleet {
	f := &fleet{power: map[int]string{28075: "stopped", 29426: "running", 29429: "running", 1: "running", 2: "running"}, powerOnOK: true}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		inst := func(id int) string {
			return fmt.Sprintf(`{"id":%d,"hostname":%q,"status":%q,"service_status":"active","cpu":{"cores":12},"memory":{"total_mb":49152},"disk_gb":500}`, id, fleetHosts[id], f.power[id])
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/compute":
			var parts []string
			for _, id := range []int{28075, 29426, 29429, 1, 2} {
				parts = append(parts, inst(id))
			}
			fmt.Fprintf(w, `{"success":true,"data":{"services":[%s],"pagination":{"page":1,"total_pages":1}}}`, strings.Join(parts, ","))
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/compute/"):
			var id int
			fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/v1/compute/"), "%d", &id)
			fmt.Fprintf(w, `{"success":true,"data":%s}`, inst(id))
		case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/power"):
			f.posts = append(f.posts, r.URL.Path)
			var id int
			fmt.Sscanf(strings.TrimPrefix(r.URL.Path, "/v1/compute/"), "%d/power", &id)
			if f.powerOnOK {
				f.power[id] = "running"
			}
			fmt.Fprint(w, `{"success":true,"data":{"message":"accepted"}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func fleetEnv(f *fleet, rc *rcConfig) (*env, *bytes.Buffer, *bytes.Buffer) {
	var out, errw bytes.Buffer
	return &env{out: &out, errw: &errw, apiBase: f.srv.URL + "/v1", rc: rc, pollEvery: 10 * time.Millisecond, getenv: func(k string) string {
		if k == "DARTNODE_TOKEN" {
			return tok
		}
		return ""
	}}, &out, &errw
}

func TestResolveID(t *testing.T) {
	f := newFleet(t)
	e, _, _ := fleetEnv(f, &rcConfig{aliases: map[string]int{"db": 29429}})
	c, _ := e.client()
	ok := map[string]int{
		"28075":                  28075,
		"db":                     29429, // alias
		"apps":                   28075, // unique first label (apps2 is a different label)
		"APPS2.afterdarksys.com": 29426, // exact, case-insensitive
		"dr1":                    29429,
	}
	for arg, want := range ok {
		if got, err := e.resolveID(context.Background(), c, arg); err != nil || got != want {
			t.Errorf("%s: got %d, %v; want %d", arg, got, err, want)
		}
	}
	for _, arg := range []string{"web", "nope", "../7", "0", "-3", "a b", "apps;reboot"} {
		if id, err := e.resolveID(context.Background(), c, arg); err == nil {
			t.Errorf("%s resolved to %d", arg, id)
		}
	}
}

func TestPowerOnWaitByName(t *testing.T) {
	f := newFleet(t)
	e, _, errw := fleetEnv(f, nil)
	if err := e.run(context.Background(), "power", []string{"apps", "on", "--yes", "--wait", "--timeout", "2s"}); err != nil {
		t.Fatalf("%v\n%s", err, errw)
	}
	if len(f.posts) != 1 || f.posts[0] != "/v1/compute/28075/power" {
		t.Fatalf("posts %v", f.posts)
	}
	if !strings.Contains(errw.String(), "is running after") {
		t.Fatalf("no completion line:\n%s", errw)
	}
}

func TestPowerWaitTimesOutWhenDartNodeIgnoresIt(t *testing.T) {
	f := newFleet(t)
	f.powerOnOK = false
	e, _, _ := fleetEnv(f, nil)
	err := e.run(context.Background(), "power", []string{"28075", "on", "--yes", "--wait", "--timeout", "1s"})
	if err == nil || !strings.Contains(err.Error(), "still stopped") {
		t.Fatalf("want a still-stopped error, got %v", err)
	}
}

func TestAliasDoesNotBypassConfirm(t *testing.T) {
	f := newFleet(t)
	e, _, _ := fleetEnv(f, &rcConfig{aliases: map[string]int{"apps": 28075}})
	for _, args := range [][]string{
		{"apps", "off", "--yes"},
		{"apps", "off", "--yes", "--confirm", "apps"}, // the alias is not the hostname
		{"apps", "reboot-hard", "--yes", "--confirm", "apps2.afterdarksys.com"},
	} {
		if err := e.run(context.Background(), "power", args); err == nil {
			t.Errorf("%v succeeded", args)
		}
	}
	if len(f.posts) != 0 {
		t.Fatalf("destructive action sent: %v", f.posts)
	}
	if err := e.run(context.Background(), "power", []string{"apps", "off", "--yes", "--confirm", "apps.afterdarksys.com"}); err != nil {
		t.Fatal(err)
	}
}

func TestWaitOnlyForPower(t *testing.T) {
	f := newFleet(t)
	e, _, _ := fleetEnv(f, nil)
	if err := e.run(context.Background(), "hostname", []string{"1", "new.example", "--yes", "--wait"}); err == nil {
		t.Fatal("--wait accepted for hostname")
	}
}

func TestStatus(t *testing.T) {
	f := newFleet(t)
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer ok.Close()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer down.Close()

	// apps is stopped: exit 3, marked.
	e, out, _ := fleetEnv(f, &rcConfig{aliases: map[string]int{"apps": 28075}, checks: []probe.Check{{Name: "authentik", URL: ok.URL}}})
	err := e.run(context.Background(), "status", nil)
	if ex, isExit := err.(exitError); !isExit || ex != 3 {
		t.Fatalf("stopped host: err %v, want exit 3", err)
	}
	if !strings.Contains(out.String(), "!!") || !strings.Contains(out.String(), "apps.afterdarksys.com") {
		t.Fatalf("output:\n%s", out)
	}

	// All running, check healthy: exit 0.
	f.power[28075] = "running"
	e, out, _ = fleetEnv(f, &rcConfig{checks: []probe.Check{{Name: "authentik", URL: ok.URL}}})
	if err := e.run(context.Background(), "status", nil); err != nil {
		t.Fatalf("healthy: %v\n%s", err, out)
	}

	// A failing check alone is a problem.
	e, out, _ = fleetEnv(f, &rcConfig{checks: []probe.Check{{Name: "authentik", URL: down.URL}}})
	if err := e.run(context.Background(), "status", nil); err == nil {
		t.Fatalf("failing check not reported:\n%s", out)
	}
}

func TestRCAliasAndCheckKeys(t *testing.T) {
	rc, err := parseRC("rc", "alias.apps = 28075\nalias.DB = 29429\ncheck.authentik = https://adsas.id/-/health/ready/\n")
	if err != nil {
		t.Fatal(err)
	}
	if rc.aliases["apps"] != 28075 || rc.aliases["db"] != 29429 || len(rc.checks) != 1 {
		t.Fatalf("%+v", rc)
	}
	for _, bad := range []string{
		"alias.apps = 0\n",
		"alias.apps = apps\n",
		"alias.a/b = 1\n",
		"alias.apps = 1\nalias.apps = 2\n",
		"check.x = http://example.com/\n",
		"check.x = https://u:p@example.com/\n",
		"check.Bad Name = https://example.com/\n",
	} {
		if _, err := parseRC("rc", bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestDuplicateExactHostnameIsAmbiguous(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("mutation sent: %s %s", r.Method, r.URL.Path)
		}
		fmt.Fprint(w, `{"success":true,"data":{"services":[
			{"id":1,"hostname":"web-1.example.com","status":"running","service_status":"active"},
			{"id":2,"hostname":"web-1.example.com","status":"running","service_status":"active"},
			{"id":3,"hostname":"old.example.com","status":"stopped","service_status":"terminated"},
			{"id":4,"hostname":"old.example.com","status":"running","service_status":"active"}],
			"pagination":{"page":1,"total_pages":1}}}`)
	}))
	defer srv.Close()
	e := &env{out: io.Discard, errw: io.Discard, apiBase: srv.URL + "/v1", getenv: func(k string) string {
		if k == "DARTNODE_TOKEN" {
			return tok
		}
		return ""
	}}
	c, _ := e.client()
	if id, err := e.resolveID(context.Background(), c, "web-1.example.com"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("duplicate hostname resolved to %d (%v)", id, err)
	}
	if err := e.run(context.Background(), "reinstall", []string{"web-1.example.com", "--os", "5", "--yes", "--confirm", "web-1.example.com"}); err == nil {
		t.Fatal("reinstall by duplicated hostname succeeded")
	}
	// A terminated record with the same name does not make the live one ambiguous.
	if id, err := e.resolveID(context.Background(), c, "old"); err != nil || id != 4 {
		t.Fatalf("old: %d %v", id, err)
	}
}

func TestRebootWaitNeedsToSeeItGoDown(t *testing.T) {
	// The instance never leaves "running": a reboot that cannot be observed fails.
	f := newFleet(t)
	e, _, _ := fleetEnv(f, nil)
	err := e.run(context.Background(), "power", []string{"29426", "reboot-hard", "--yes", "--confirm", "apps2.afterdarksys.com", "--wait", "--timeout", "1s"})
	if err == nil || !strings.Contains(err.Error(), "never seen going down") {
		t.Fatalf("got %v", err)
	}

	// It goes down then comes back: success.
	f2 := newFleet(t)
	f2.powerOnOK = false
	f2.power[29426] = "running"
	go func() {
		time.Sleep(30 * time.Millisecond)
		f2.mu.Lock()
		f2.power[29426] = "stopped"
		f2.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		f2.mu.Lock()
		f2.power[29426] = "running"
		f2.mu.Unlock()
	}()
	e2, _, errw := fleetEnv(f2, nil)
	if err := e2.run(context.Background(), "power", []string{"29426", "reboot-hard", "--yes", "--confirm", "apps2.afterdarksys.com", "--wait", "--timeout", "2s"}); err != nil {
		t.Fatalf("%v\n%s", err, errw)
	}
}

func TestWaitCancelledSaysSo(t *testing.T) {
	f := newFleet(t)
	f.powerOnOK = false
	e, _, _ := fleetEnv(f, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := e.run(ctx, "power", []string{"28075", "on", "--yes", "--wait", "--timeout", "1m"})
	if err == nil || !strings.Contains(err.Error(), "stopped waiting") {
		t.Fatalf("got %v", err)
	}
}

func TestStatusIgnoresTerminated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"success":true,"data":{"services":[
			{"id":1,"hostname":"live","status":"running","service_status":"active"},
			{"id":2,"hostname":"gone","status":"stopped","service_status":"terminated"}],
			"pagination":{"page":1,"total_pages":1}}}`)
	}))
	defer srv.Close()
	var out bytes.Buffer
	e := &env{out: &out, errw: io.Discard, apiBase: srv.URL + "/v1", getenv: func(k string) string {
		if k == "DARTNODE_TOKEN" {
			return tok
		}
		return ""
	}}
	if err := e.status(context.Background()); err != nil {
		t.Fatalf("terminated record counted as a problem: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "--  2") {
		t.Fatalf("terminated row not marked:\n%s", out.String())
	}
}

func TestTimeoutOnlyCheckedWithWait(t *testing.T) {
	f := newFleet(t)
	e, _, _ := fleetEnv(f, nil)
	if err := e.run(context.Background(), "power", []string{"28075", "on", "--yes", "--timeout", "0"}); err != nil {
		t.Fatalf("--timeout without --wait rejected: %v", err)
	}
	if err := e.run(context.Background(), "power", []string{"28075", "on", "--yes", "--wait", "--timeout", "1ms"}); err == nil {
		t.Fatal("1ms timeout accepted")
	}
}
