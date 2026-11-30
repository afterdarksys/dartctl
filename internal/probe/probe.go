// Package probe runs HTTP health checks for `dartctl status` and the monitor.
//
// Threats: a check URL comes from the operator's own config, but it is still
// held to https (plain http only on loopback), must not carry credentials,
// and is never followed through a redirect, so a compromised endpoint cannot
// bounce dartctl elsewhere. Every check has a hard timeout and the response
// body is discarded unread past a small cap. It does NOT prove the service is
// correct, only that it answered.
package probe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"

	"github.com/afterdarksys/dartctl/internal/api"
)

// Check is one named URL to probe.
type Check struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Result is the outcome of one check. OK means the server answered with a
// status from 200 to 399.
type Result struct {
	Name    string        `json:"name"`
	URL     string        `json:"url"`
	Code    int           `json:"code,omitempty"`
	Latency time.Duration `json:"latency_ns"`
	OK      bool          `json:"ok"`
	Error   string        `json:"error,omitempty"`
}

// Timeout bounds each check.
const Timeout = 10 * time.Second

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// Validate checks a check's name and URL.
func Validate(c Check) error {
	if !nameRE.MatchString(c.Name) {
		return fmt.Errorf("check name %q must be lowercase letters, digits, . _ -", c.Name)
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("check %s: invalid URL", c.Name)
	}
	if u.User != nil {
		return fmt.Errorf("check %s: URL must not carry credentials", c.Name)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return fmt.Errorf("check %s: URL must use https (http only for localhost)", c.Name)
	}
	return nil
}

// Redact returns raw with any query string replaced by "?…", for display in
// tables and alerts: a query may carry a credential.
func Redact(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(invalid URL)"
	}
	hidden := u.RawQuery != "" || u.ForceQuery || u.Fragment != ""
	u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = "", false, "", ""
	if hidden {
		return u.String() + "?…"
	}
	return u.String()
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

var client = &http.Client{
	Timeout:   Timeout,
	Transport: api.Transport(),
	// A redirect is an answer (Authentik's root redirects to its login flow);
	// it is reported, never followed.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Run probes every check concurrently and returns results in input order.
func Run(ctx context.Context, checks []Check) []Result {
	out := make([]Result, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Add(1)
		go func(i int, c Check) {
			defer wg.Done()
			out[i] = one(ctx, c)
		}(i, c)
	}
	wg.Wait()
	return out
}

func one(ctx context.Context, c Check) Result {
	r := Result{Name: c.Name, URL: c.URL}
	if err := Validate(c); err != nil {
		r.Error = err.Error()
		return r
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		r.Error = "build request"
		return r
	}
	req.Header.Set("User-Agent", "dartctl-probe")
	start := time.Now()
	resp, err := client.Do(req)
	r.Latency = time.Since(start)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			r.Error = "timed out"
		} else {
			r.Error = err.Error()
		}
		return r
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 16*1024))
	resp.Body.Close()
	r.Code = resp.StatusCode
	r.OK = resp.StatusCode >= 200 && resp.StatusCode < 400
	return r
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
