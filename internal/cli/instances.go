package cli

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/afterdarksys/dartctl/internal/api"
	"github.com/afterdarksys/dartctl/internal/probe"
)

var instanceNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

// resolveID turns an instance argument into an id: a positive number is
// used as is; otherwise an rc alias, then an exact hostname, then a unique
// first label ("apps" for apps.example.com). Terminated records are ignored.
// Two matches at the same level are an error, never a guess: a destructive
// --confirm compares hostnames, so it cannot tell two same-named instances apart.
func (e *env) resolveID(ctx context.Context, c *api.Client, arg string) (int, error) {
	if n, err := strconv.Atoi(arg); err == nil {
		if n <= 0 {
			return 0, usagef("instance id must be a positive number")
		}
		return n, nil
	}
	if !instanceNameRE.MatchString(arg) {
		return 0, usagef("instance %q: give an id, an rc alias or a hostname", clipArg(arg))
	}
	name := strings.ToLower(arg)
	if e.rc != nil {
		if id, ok := e.rc.aliases[name]; ok {
			return id, nil
		}
	}
	list, err := c.Instances(ctx, "")
	if err != nil {
		return 0, err
	}
	var exact, label []api.Instance
	for _, in := range list {
		if in.ServiceStatus == "terminated" {
			continue
		}
		h := strings.ToLower(in.Hostname)
		if h == name {
			exact = append(exact, in)
		} else if first, _, _ := strings.Cut(h, "."); first == name {
			label = append(label, in)
		}
	}
	for _, m := range [][]api.Instance{exact, label} {
		switch len(m) {
		case 0:
			continue
		case 1:
			return m[0].ID, nil
		}
		var names []string
		for _, in := range m {
			names = append(names, fmt.Sprintf("%s (%d)", in.Hostname, in.ID))
		}
		return 0, usagef("%q is ambiguous: %s; use the numeric id", arg, strings.Join(names, ", "))
	}
	return 0, usagef("no instance, alias or hostname matches %q (dartctl compute list)", arg)
}

func clipArg(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

// waitPower polls the instance until its power state is want, or the
// timeout passes. DartNode can accept a power action and not perform it;
// this is how that becomes an error instead of silence. For a reboot
// (mustLeave), "running" only counts once the instance has been seen in some
// other state: a reboot that never visibly happened is reported, not assumed.
func (e *env) waitPower(parent context.Context, c *api.Client, id int, want string, timeout time.Duration, mustLeave bool) error {
	every := e.pollEvery
	if every <= 0 {
		every = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	start := time.Now()
	last, left := "", false
	for {
		in, err := c.Instance(ctx, id)
		if err == nil {
			if in.Status != last {
				fmt.Fprintf(e.errw, "%s (%d): %s\n", in.Hostname, id, in.Status)
				last = in.Status
			}
			if in.Status != want {
				left = true
			} else if !mustLeave || left {
				fmt.Fprintf(e.errw, "%s (%d) is %s after %s\n", in.Hostname, id, want, time.Since(start).Round(time.Second))
				return nil
			}
		} else if ctx.Err() == nil {
			fmt.Fprintf(e.errw, "poll: %v\n", err)
		}
		select {
		case <-ctx.Done():
			if parent.Err() != nil {
				return fmt.Errorf("stopped waiting for instance %d (last seen %s): %w", id, orUnknown(last), parent.Err())
			}
			if mustLeave && !left {
				return fmt.Errorf("instance %d stayed %s for %s: DartNode accepted the reboot but it was never seen going down (it may have been too fast to observe, or not happened)", id, orUnknown(last), timeout)
			}
			return fmt.Errorf("instance %d is still %s after %s: DartNode accepted the action but has not done it", id, orUnknown(last), timeout)
		case <-time.After(every):
		}
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// problem says whether an instance counts against status. Terminated records
// are history, not outages.
func problem(in api.Instance) bool {
	return in.ServiceStatus != "terminated" && (in.Status != "running" || in.ServiceStatus != "active")
}

type statusReport struct {
	Healthy   bool           `json:"healthy"`
	Problems  int            `json:"problems"`
	Instances []api.Instance `json:"instances"`
	Checks    []probe.Result `json:"checks"`
}

// status prints every instance's power and service state plus the rc
// health checks, and exits 3 when anything is not healthy.
func (e *env) status(ctx context.Context) error {
	c, err := e.client()
	if err != nil {
		return err
	}
	var checks []probe.Check
	if e.rc != nil {
		checks = e.rc.checks
	}
	type res struct {
		list []api.Instance
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		l, err := c.Instances(ctx, "")
		ch <- res{l, err}
	}()
	results := probe.Run(ctx, checks)
	r := <-ch
	if r.err != nil {
		return r.err
	}
	sort.Slice(r.list, func(i, j int) bool { return r.list[i].Hostname < r.list[j].Hostname })
	alias := map[int]string{}
	if e.rc != nil {
		for n, id := range e.rc.aliases {
			if a, ok := alias[id]; !ok || n < a {
				alias[id] = n
			}
		}
	}
	for i := range results {
		results[i].URL = probe.Redact(results[i].URL)
	}
	rep := statusReport{Instances: r.list, Checks: results}
	for _, in := range r.list {
		if problem(in) {
			rep.Problems++
		}
	}
	for _, cr := range results {
		if !cr.OK {
			rep.Problems++
		}
	}
	rep.Healthy = rep.Problems == 0
	if rep.Checks == nil {
		rep.Checks = []probe.Result{}
	}
	err = e.print(rep, func(w *tabwriter.Writer) {
		fmt.Fprintln(w, "\tID\tHOSTNAME\tALIAS\tPOWER\tSERVICE\tCPU\tRAM\tDISK")
		for _, in := range r.list {
			mark := "ok"
			switch {
			case in.ServiceStatus == "terminated":
				mark = "--"
			case problem(in):
				mark = "!!"
			}
			a := alias[in.ID]
			if a == "" {
				a = "-"
			}
			fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\t%s\t%d\t%dG\t%dG\n", mark, in.ID, in.Hostname, a, in.Status, in.ServiceStatus, in.CPU.Cores, in.Memory.TotalMB/1024, in.DiskGB)
		}
		if len(results) > 0 {
			// Checks get their own columns: flush the instance table first.
			w.Flush()
			fmt.Fprintln(e.out)
			w = tabwriter.NewWriter(e.out, 0, 2, 2, ' ', 0)
			defer w.Flush()
			fmt.Fprintln(w, "\tCHECK\tRESULT\tTIME\tURL")
			for _, cr := range results {
				mark, result := "ok", strconv.Itoa(cr.Code)
				if !cr.OK {
					mark = "!!"
					if cr.Error != "" {
						result = cr.Error
					}
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", mark, cr.Name, result, cr.Latency.Round(time.Millisecond), probe.Redact(cr.URL))
			}
		}
	})
	if err != nil {
		return err
	}
	if !rep.Healthy {
		fmt.Fprintf(e.errw, "%d problem(s)\n", rep.Problems)
		return exitError(3)
	}
	return nil
}
