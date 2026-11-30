package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/afterdarksys/dartctl/internal/monitor"
	"github.com/afterdarksys/dartctl/internal/secretfile"
	"github.com/afterdarksys/dartctl/internal/webhook"
)

func (e *env) monitor(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("usage: dartctl monitor check|serve|test-alert|accept-specs|send-test")
	}
	f := newFlags("monitor")
	cfgPath := f.fs.String("config", "", "")
	secretFile := f.fs.String("secret-file", "", "")
	target := f.fs.String("url", "", "")
	event := f.fs.String("event", "service.power.reboot", "")
	if err := f.parse(args[1:]); err != nil {
		return err
	}
	logf := func(format string, a ...any) {
		fmt.Fprintf(e.errw, "%s %s\n", time.Now().UTC().Format(time.RFC3339), fmt.Sprintf(format, a...))
	}
	if args[0] == "send-test" {
		return e.sendTest(ctx, *secretFile, *target, *event)
	}
	if *cfgPath == "" && e.rc != nil {
		*cfgPath = e.rc.monitorConfig
	}
	if *cfgPath == "" {
		return usagef("usage: dartctl monitor %s --config FILE", args[0])
	}
	cfg, err := monitor.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	d, err := monitor.NewDispatcher(cfg.Sinks)
	if err != nil {
		return err
	}
	d.Log = logf
	switch args[0] {
	case "accept-specs":
		if !cfg.Expect.TrackSpecs {
			return usagef("accept-specs needs \"track_specs\": true in %s (pinned expect.specs are edited in the config)", *cfgPath)
		}
		st, err := monitor.OpenStore(cfg.StateDir)
		if errors.Is(err, monitor.ErrStoreBusy) {
			// monitor serve owns the store: leave it a request instead.
			if err := monitor.RequestAcceptSpecs(cfg.StateDir); err != nil {
				return err
			}
			fmt.Fprintln(e.errw, "monitor serve is running; it will adopt the current sizes on its next reconcile pass")
			return nil
		}
		if err != nil {
			return err
		}
		defer st.Close()
		specs, err := monitor.AcceptSpecs(ctx, cfg, st)
		if err != nil {
			return err
		}
		hosts := make([]string, 0, len(specs))
		for h := range specs {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		err = e.print(specs, func(w *tabwriter.Writer) {
			fmt.Fprintln(w, "HOSTNAME\tCPU\tRAM\tDISK")
			for _, h := range hosts {
				s := specs[h]
				fmt.Fprintf(w, "%s\t%d\t%dG\t%dG\n", h, s.CPU, s.RAMGB, s.DiskGB)
			}
		})
		fmt.Fprintln(e.errw, "baseline recorded in", cfg.StateDir)
		return err
	case "check":
		st, err := monitor.OpenStore(cfg.StateDir)
		if err != nil {
			return err
		}
		defer st.Close()
		open, err := monitor.CheckOnce(ctx, cfg, d, st, time.Now())
		if open == nil {
			open = []monitor.Alert{}
		}
		if e.jsonOut || len(open) > 0 {
			e.print(open, nil)
		} else if err == nil {
			fmt.Fprintln(e.out, "no open findings")
		}
		if err != nil {
			return err
		}
		for _, a := range open {
			if a.Severity == monitor.Critical {
				return exitError(3)
			}
		}
		return nil
	case "serve":
		return monitor.Serve(ctx, cfg, d, logf)
	case "test-alert":
		return d.Send(ctx, monitor.Alert{Key: "test", Severity: monitor.Critical, Level: "critical", Title: "dartctl test alert", Detail: "If you can read this, alert delivery works.", Source: "test", Time: time.Now()})
	}
	return usagef("usage: dartctl monitor check|serve|test-alert|accept-specs|send-test")
}

var eventType = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_]+){1,4}$`)

// sendTest posts a correctly signed sample delivery to a receiver, so an
// operator can prove the whole path before registering with DartNode.
func (e *env) sendTest(ctx context.Context, secretFile, target, event string) error {
	if secretFile == "" || target == "" {
		return usagef("usage: dartctl monitor send-test --secret-file FILE --url URL [--event TYPE]")
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1"))) {
		return usagef("--url must be https (or http on loopback)")
	}
	secret, err := secretfile.Read(secretFile)
	if err != nil {
		return err
	}
	id := "evt_dartctltest" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if !eventType.MatchString(event) {
		return usagef("--event must look like a DartNode event type, e.g. service.power.reboot")
	}
	body, err := json.Marshal(map[string]any{
		"id": id, "type": event, "created_at": time.Now().UTC().Format(time.RFC3339),
		"data": map[string]any{"hostname": "dartctl-test", "service_id": 0},
	})
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "dartctl-send-test")
	req.Header.Set("X-DartNode-Event", event)
	req.Header.Set("X-DartNode-Timestamp", ts)
	req.Header.Set("X-DartNode-Signature", webhook.Header([]byte(secret), ts, body))
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	fmt.Fprintf(e.out, "receiver answered HTTP %d for %s (%s)\n", resp.StatusCode, id, event)
	if resp.StatusCode != 200 {
		return exitError(1)
	}
	return nil
}
