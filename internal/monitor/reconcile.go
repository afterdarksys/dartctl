package monitor

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/afterdarksys/dartctl/internal/api"
	"github.com/afterdarksys/dartctl/internal/probe"
)

// Expect describes the account state that counts as healthy.
type Expect struct {
	Hosts         []string `json:"hosts,omitempty"` // every hostname that must exist, run and be active
	AlertNewHosts bool     `json:"alert_new_hosts,omitempty"`
	IPs           []string `json:"ips,omitempty"`         // addresses that must stay attached
	MinCredit     *float64 `json:"min_credit,omitempty"`  // warn when credit falls below this (USD)
	WebhookID     int      `json:"webhook_id,omitempty"`  // the webhook that must stay enabled
	WebhookURL    string   `json:"webhook_url,omitempty"` // or: the receiver URL a webhook must point at

	// Specs pins an instance's size by hostname; only the fields given are
	// compared. A shrink is critical, growth a warning.
	Specs map[string]Spec `json:"specs,omitempty"`
	// TrackSpecs records each instance's size the first time it is seen and
	// alerts when it changes. `dartctl monitor accept-specs` adopts the
	// current sizes as the new baseline. Pinned Specs win over the baseline.
	TrackSpecs bool `json:"track_specs,omitempty"`
	// Checks are HTTP health checks (https, 200-399 is healthy).
	Checks []probe.Check `json:"checks,omitempty"`
}

// Spec is an instance's size. Zero fields in a pinned spec are not compared.
// Pinned specs normally give ram_gb; recorded baselines carry ram_mb too, and
// RAM is compared in MB whenever the wanted spec has it.
type Spec struct {
	CPU    int `json:"cpu,omitempty"`
	RAMGB  int `json:"ram_gb,omitempty"`
	RAMMB  int `json:"ram_mb,omitempty"`
	DiskGB int `json:"disk_gb,omitempty"`
}

// SpecOf reads an instance's size.
func SpecOf(in api.Instance) Spec {
	return Spec{CPU: in.CPU.Cores, RAMGB: in.Memory.TotalMB / 1024, RAMMB: in.Memory.TotalMB, DiskGB: in.DiskGB}
}

func (s Spec) String() string {
	return fmt.Sprintf("%d CPU / %s RAM / %dG disk", s.CPU, ramString(s.RAMMB, s.RAMGB), s.DiskGB)
}

func ramString(mb, gb int) string {
	if mb > 0 && mb%1024 != 0 {
		return fmt.Sprintf("%dM", mb)
	}
	if mb > 0 {
		return fmt.Sprintf("%dG", mb/1024)
	}
	return fmt.Sprintf("%dG", gb)
}

// liveByHost groups non-terminated instances by hostname.
func liveByHost(instances []api.Instance) map[string][]api.Instance {
	m := map[string][]api.Instance{}
	for _, in := range instances {
		if in.ServiceStatus != "terminated" {
			m[in.Hostname] = append(m[in.Hostname], in)
		}
	}
	return m
}

// specDrift compares have with want (zero fields in want are skipped). It
// returns the changed fields and whether anything shrank.
func specDrift(want, have Spec) (changes []string, shrank bool) {
	cmp := func(name string, w, h int, unit string) {
		if w == 0 || w == h {
			return
		}
		changes = append(changes, fmt.Sprintf("%s %d%s -> %d%s", name, w, unit, h, unit))
		if h < w {
			shrank = true
		}
	}
	cmp("cpu", want.CPU, have.CPU, "")
	if want.RAMMB > 0 {
		if want.RAMMB != have.RAMMB {
			changes = append(changes, fmt.Sprintf("ram %s -> %s", ramString(want.RAMMB, 0), ramString(have.RAMMB, 0)))
			if have.RAMMB < want.RAMMB {
				shrank = true
			}
		}
	} else {
		cmp("ram", want.RAMGB, have.RAMGB, "G")
	}
	cmp("disk", want.DiskGB, have.DiskGB, "G")
	return changes, shrank
}

// Reconcile reads the account and returns every open finding. Read errors are
// findings too, so a broken token or API outage is reported, not hidden. It
// also returns the key prefixes it could not evaluate this pass; Transition
// keeps their earlier findings open instead of reporting them resolved.
// baseline holds recorded instance sizes (TrackSpecs); observed returns the
// sizes seen this pass, nil when instances could not be listed.
func Reconcile(ctx context.Context, c *api.Client, ex Expect, baseline map[string]Spec, now time.Time) (out []Alert, unevaluated []string, observed map[string]Spec) {
	add := func(key string, sev Severity, title, detail string) {
		out = append(out, Alert{Key: key, Severity: sev, Level: sev.String(), Title: title, Detail: detail, Source: "reconcile", Time: now})
	}

	instances, err := c.Instances(ctx, "")
	if err != nil {
		add("api:compute", Critical, "DartNode API: cannot list instances", err.Error())
		unevaluated = append(unevaluated, "host:", "spec:")
	} else {
		byHost := map[string]api.Instance{}
		observed = map[string]Spec{}
		live := liveByHost(instances)
		for _, in := range instances {
			byHost[in.Hostname] = in
		}
		for h, ins := range live {
			if len(ins) == 1 {
				observed[h] = SpecOf(ins[0])
			}
		}
		judged := map[string]bool{}
		for _, in := range instances {
			// A terminated record keeps its name but not its resources. Two
			// live instances sharing a hostname cannot be told apart by a
			// hostname-keyed baseline: say so instead of comparing either.
			if in.ServiceStatus == "terminated" || judged[in.Hostname] {
				continue
			}
			judged[in.Hostname] = true
			if n := len(live[in.Hostname]); n > 1 && (ex.TrackSpecs || ex.Specs[in.Hostname] != (Spec{})) {
				var ids []string
				for _, d := range live[in.Hostname] {
					ids = append(ids, fmt.Sprint(d.ID))
				}
				add("spec:"+in.Hostname+":duplicate", Warning, fmt.Sprintf("%d live DartNode instances share hostname %s; size not checked", n, in.Hostname), "service_ids="+strings.Join(ids, ","))
				continue
			}
			want, pinned := ex.Specs[in.Hostname]
			if !pinned {
				if !ex.TrackSpecs {
					continue
				}
				var known bool
				if want, known = baseline[in.Hostname]; !known {
					continue
				}
			}
			changes, shrank := specDrift(want, SpecOf(in))
			if len(changes) == 0 {
				continue
			}
			sev := Warning
			if shrank {
				sev = Critical
			}
			detail := fmt.Sprintf("service_id=%d now %s", in.ID, SpecOf(in))
			if !pinned {
				detail += "; if expected, run: dartctl monitor accept-specs (safe while serve runs)"
			}
			add("spec:"+in.Hostname, sev, fmt.Sprintf("DartNode instance %s changed size: %s", in.Hostname, strings.Join(changes, ", ")), detail)
		}
		for _, h := range ex.Hosts {
			in, ok := byHost[h]
			switch {
			case !ok:
				add("host:"+h+":missing", Critical, "DartNode instance missing: "+h, "not returned by /v1/compute")
			case in.ServiceStatus != "active":
				add("host:"+h+":service", Critical, fmt.Sprintf("DartNode instance %s is %s", h, in.ServiceStatus), fmt.Sprintf("service_id=%d", in.ID))
			case in.Status != "running":
				add("host:"+h+":power", Critical, fmt.Sprintf("DartNode instance %s is %s", h, in.Status), fmt.Sprintf("service_id=%d", in.ID))
			}
		}
		if ex.AlertNewHosts && len(ex.Hosts) > 0 {
			want := map[string]bool{}
			for _, h := range ex.Hosts {
				want[h] = true
			}
			for _, in := range instances {
				if !want[in.Hostname] {
					add("host:"+in.Hostname+":unexpected", Warning, "Unexpected DartNode instance: "+in.Hostname, fmt.Sprintf("service_id=%d status=%s", in.ID, in.ServiceStatus))
				}
			}
		}
	}

	invoices, err := c.AllInvoices(ctx)
	if err != nil {
		add("api:invoices", Critical, "DartNode API: cannot list invoices", err.Error())
		unevaluated = append(unevaluated, "invoice:")
	} else {
		for _, inv := range invoices {
			if inv.Status == "paid" || inv.Status == "refunded" {
				continue
			}
			sev := Warning
			if inv.Status == "overdue" || pastDue(inv.DueAt, now) {
				sev = Critical
			}
			add(fmt.Sprintf("invoice:%d", inv.ID), sev, fmt.Sprintf("DartNode invoice %d is %s ($%.2f)", inv.ID, inv.Status, inv.Total), fmt.Sprintf("due %s: %s", inv.DueAt, clip(inv.Description, 120)))
		}
	}

	bal, err := c.Balance(ctx)
	if err != nil {
		add("api:balance", Critical, "DartNode API: cannot read balance", err.Error())
		unevaluated = append(unevaluated, "balance:")
	} else {
		credit := -bal.Balance
		if bal.Balance > 0 {
			add("balance:owed", Critical, fmt.Sprintf("DartNode balance owed: $%.2f", bal.Balance), "")
		} else if ex.MinCredit != nil && credit < *ex.MinCredit {
			add("balance:low", Warning, fmt.Sprintf("DartNode credit low: $%.2f (alert below $%.2f)", credit, *ex.MinCredit), "")
		}
	}

	if len(ex.IPs) > 0 {
		ips, err := c.IPs(ctx)
		if err != nil {
			add("api:ips", Critical, "DartNode API: cannot list IPs", err.Error())
			unevaluated = append(unevaluated, "ip:")
		} else {
			have := map[string]bool{}
			for _, ip := range ips {
				if ip.AttachedTo != nil {
					have[ip.Address] = true
				}
			}
			for _, want := range ex.IPs {
				if !have[want] {
					add("ip:"+want, Critical, "DartNode IP not attached: "+want, "")
				}
			}
		}
	}

	if ex.WebhookID == 0 && ex.WebhookURL != "" {
		hooks, err := c.Webhooks(ctx)
		if err != nil {
			add("api:webhook", Warning, "DartNode API: cannot list webhooks", err.Error())
			unevaluated = append(unevaluated, "webhook:")
		} else {
			found := 0
			for _, h := range hooks {
				if h.URL == ex.WebhookURL {
					found++
					if disabled, known := api.WebhookDisabled(h); known && disabled {
						add(fmt.Sprintf("webhook:%d:disabled", h.ID), Critical, fmt.Sprintf("DartNode webhook %d is disabled", h.ID), "DartNode disables a webhook after 10 failed deliveries; fix the receiver, then re-enable it")
					}
				}
			}
			if found == 0 {
				add("webhook:missing", Critical, "No DartNode webhook points at "+ex.WebhookURL, "events are not being delivered; run scripts/setup-webhook.sh")
			}
		}
	}

	if ex.WebhookID > 0 {
		w, err := c.WebhookDetail(ctx, ex.WebhookID)
		switch {
		case api.IsStatus(err, 404):
			add("webhook:missing", Critical, fmt.Sprintf("DartNode webhook %d no longer exists", ex.WebhookID), "events are not being delivered")
		case err != nil:
			add("api:webhook", Warning, "DartNode API: cannot read webhook", err.Error())
			unevaluated = append(unevaluated, "webhook:")
		default:
			if disabled, known := api.WebhookDisabled(w); known && disabled {
				add("webhook:disabled", Critical, fmt.Sprintf("DartNode webhook %d is disabled", ex.WebhookID), "DartNode disables a webhook after 10 failed deliveries; fix the receiver, then re-enable it")
			}
		}
	}

	for _, r := range probe.Run(ctx, ex.Checks) {
		if r.OK {
			continue
		}
		why := r.Error
		if why == "" {
			why = fmt.Sprintf("HTTP %d", r.Code)
		}
		add("check:"+r.Name, Critical, fmt.Sprintf("Health check %s failing: %s", r.Name, why), probe.Redact(r.URL))
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, unevaluated, observed
}

func pastDue(due string, now time.Time) bool {
	t, err := time.Parse(time.RFC3339, due)
	return err == nil && now.After(t)
}

// RemindEvery re-sends a still-open critical finding at most this often.
const RemindEvery = 24 * time.Hour

// Transition compares current findings with the stored ones and returns the
// alerts to send: new findings, severity changes, daily reminders for open
// criticals, and a resolved notice for each finding that cleared. The caller
// saves the returned state only after sending.
func Transition(prev map[string]Finding, current []Alert, unevaluated []string, now time.Time) ([]Alert, map[string]Finding) {
	next := map[string]Finding{}
	var send []Alert
	for _, a := range current {
		f, open := prev[a.Key]
		switch {
		case !open:
			f = Finding{Severity: a.Severity.String(), Title: a.Title, Since: now, Notified: now}
			send = append(send, a)
		case f.Severity != a.Severity.String():
			f.Severity, f.Title, f.Notified = a.Severity.String(), a.Title, now
			send = append(send, a)
		case a.Severity == Critical && now.Sub(f.Notified) >= RemindEvery:
			f.Notified = now
			a.Detail = strings.TrimSpace(a.Detail + fmt.Sprintf(" (open since %s)", f.Since.UTC().Format(time.RFC3339)))
			send = append(send, a)
		}
		next[a.Key] = f
	}
	for key, f := range prev {
		if _, still := next[key]; still {
			continue
		}
		if hasAnyPrefix(key, unevaluated) {
			next[key] = f // could not check this pass: still open, no news
			continue
		}
		sev, _ := ParseSeverity(f.Severity)
		send = append(send, Alert{Key: key, Severity: sev, Level: sev.String(), Title: f.Title, Detail: "cleared", Source: "reconcile", Resolved: true, Time: now})
	}
	return send, next
}

func hasAnyPrefix(key string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}
