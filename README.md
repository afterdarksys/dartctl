# dartctl

An unofficial command line and monitor for the [DartNode](https://dartnode.com)
API. It is not affiliated with or supported by DartNode.

`dartctl` does three things:

- **CLI.** Covers the whole v1 API: instances, power, console, configuration,
  IPs and reverse DNS, billing, deploy and webhooks.
- **Webhook receiver.** Verifies every delivery's signature before it raises an
  alert.
- **Reconciler.** Checks the account on a schedule, so a missed delivery, a
  disabled webhook or a past-due invoice is still caught.

It is a single static Go binary with no third-party dependencies.

## Install

```sh
go install github.com/afterdarksys/dartctl/cmd/dartctl@latest
# or
git clone https://github.com/afterdarksys/dartctl && cd dartctl && go build -o dartctl ./cmd/dartctl
```

## API token

Create a service key in the DartNode dashboard (Settings → API Keys) with only
the scopes you need. Then save it to a file only you can read:

```sh
mkdir -p ~/.config/dartctl
( umask 077; cat > ~/.config/dartctl/token )   # paste the dnt_ token, then Ctrl-D
```

`dartctl` looks for the token in this order:
1. `--token-file FILE`. When given, it always wins.
2. `$DARTNODE_TOKEN`
3. `$DARTCTL_TOKEN_FILE`
4. `~/.config/dartctl/token`

It refuses token files that other users can read, and files owned by anyone
other than you or root. Global flags go before the command:
`dartctl --json compute list`. There is deliberately no
`--token` flag, because command-line arguments are visible to other processes
and stay in shell history.

| Use | Scopes |
| --- | --- |
| Reading and monitoring | `account.read services.read billing.read network.read webhooks.read` |
| Registering webhooks | add `webhooks.write`, ideally in a separate key used once |
| Power, console, reinstall, deploy, rDNS | add only the scopes you will use |

### Config file

`~/.dartctlrc` (or `$DARTCTLRC`, or `--rc FILE`) holds defaults so plain
`dartctl compute list` just works. It must be mode 600 and owned by you, like a
token file; anything else is refused. One `key = value` per line, `#` comments:

```ini
token_file = ~/.config/dartctl/token   # or: api_key = dnt_...
api = https://api.dartnode.net/v1
json = false
monitor_config = ~/.config/dartctl/monitor.json   # used when --config is omitted

alias.apps = 28075                                  # dartctl power apps on --wait
check.authentik = https://auth.example.com/-/health/ready/   # shown by dartctl status
```

Unknown or repeated keys are errors. `--token-file`, `$DARTNODE_TOKEN`,
`$DARTCTL_TOKEN_FILE`, `--api` and `--json` override the file; `--no-rc` skips
it. `dartctl config` prints the effective settings and where the token came
from, showing the token only as a SHA-256 fingerprint.

## CLI

```sh
dartctl status                     # every instance + rc health checks; exit 3 if anything is wrong
dartctl compute list
dartctl compute get 123
dartctl ips list
dartctl billing balance            # shows credit or the amount owed
dartctl billing invoices --open    # everything that is not paid or refunded
dartctl billing services           # VPS/VDS/block storage and addons, from invoice line items
dartctl webhooks list
dartctl --json compute list        # raw JSON for scripts
```

Every change needs `--yes`. Destructive changes also need `--confirm` with the
instance's exact hostname. `dartctl` fetches the instance and refuses on any
mismatch:

```sh
dartctl power 123 shutdown --yes                     # graceful ACPI shutdown
dartctl power 123 off --yes --confirm web-1          # hard power off
dartctl power 123 reboot-hard --yes --confirm web-1
dartctl reinstall 123 --os 5 --yes --confirm web-1   # wipes the disk
dartctl reset-password 123 --yes --confirm web-1
dartctl hostname 123 web-2.example.com --yes
dartctl rdns set 192.0.2.10 mail.example.com --yes
dartctl rdns clear 192.0.2.10 --yes --confirm 192.0.2.10
dartctl deploy estimate --plan 1 --region us-dal --hostname n1 --os 1 --os-version 5
dartctl deploy create   --plan 1 --region us-dal --hostname n1 --os 1 --os-version 5 --yes
```

Without `--yes`, `deploy create` prints the price estimate and stops.

Anywhere an instance id is taken you can give an rc alias, the full hostname,
or its first label when that is unique (`apps` for `apps.example.com`).
Terminated records are ignored. An ambiguous name, including two live
instances with the same hostname, is an error, never a guess: use the id. Destructive changes still need
`--confirm` with the full hostname, even when the instance is named by alias.

`power ... --wait` polls until DartNode reports the new power state (every 5
seconds, up to `--timeout`, default 5m) and fails if it never does. DartNode
can accept a power action and not carry it out; `--wait` turns that into an
error instead of silence. For `reboot-hard` it only reports success after
seeing the instance leave `running` and come back, so a reboot too fast to
observe is reported as unconfirmed rather than assumed:

```sh
dartctl power apps on --yes --wait
dartctl power apps reboot-hard --yes --confirm apps.example.com --wait --timeout 10m
```

## Monitoring

`dartctl monitor serve --config monitor.json` runs two things.

**Webhook receiver** (`POST /dartnode/webhook`):
- Verifies `X-DartNode-Signature` (`v1=` HMAC-SHA256 over `timestamp.body`)
  with a 5-minute replay window and a 64 KiB body limit.
- Dedupes on the event ID, so a retried or replayed delivery alerts once.
- Stores each event before answering, so a crash never loses an
  acknowledged event.
- During secret rotation, accepts both the current and the previous secret.
- Delivers alerts from its own worker, so a slow reconcile pass never delays
  them. An event no sink accepts for a day moves to `state_dir/inbox/failed/`
  instead of blocking later ones.

**Reconciler** (every `interval`, default 15 minutes) alerts when any of these
holds:
- an expected host is missing, stopped or not active
- an unexpected host appears (optional)
- an invoice is unpaid or overdue
- a balance is owed, or credit falls below `min_credit`
- an expected IP is detached
- the monitored webhook was disabled or deleted. Set `expect.webhook_url` (or
  `webhook_id`). DartNode disables a webhook after 10 failed deliveries, so
  this check is what notices.
- an instance changed size. Pin sizes in `expect.specs` (`{"web-1":
  {"cpu": 12, "ram_gb": 64, "disk_gb": 500}}`; only the fields given are
  compared), or set `expect.track_specs` to record each instance's size the
  first time it is seen. A shrink is critical, growth a warning. A tracked
  change stays open until `dartctl monitor accept-specs` adopts the new sizes
  (while `monitor serve` holds the state_dir, it leaves a request that serve
  applies on its next pass). Terminated records are not judged.
- an HTTP health check in `expect.checks` (`[{"name": "authentik", "url":
  "https://..."}]`) fails: https only, redirects count as an answer and are
  not followed, 200-399 is healthy, 10-second timeout. A query string is
  shown as `?…` in output and alerts, in case it carries a credential.

It alerts on change: new, worse, and resolved findings. Open critical findings
are re-sent daily. When part of the API cannot be read, the findings in that
area stay open, and an API-error finding is raised instead of a false
"resolved".

One process owns a `state_dir` at a time; it is locked. Give `monitor check`
its own `state_dir` if `monitor serve` is running.

Run `dartctl monitor check --config monitor.json` for a single pass, from cron or
CI. It exits 3 while a critical finding is open.

### Alert sinks

Credentials are always read from files:

| `type` | Delivers to | Needs |
| --- | --- | --- |
| `stdout` | JSON lines (journald, Docker logs) | — |
| `slack` | Slack or Mattermost incoming webhook | `url_file` |
| `discord` | Discord webhook | `url_file` |
| `webhook` | any HTTPS endpoint, as the alert JSON | `url_file` |
| `matrix` | a Matrix room, as an `m.notice` | `homeserver`, `room_id`, `token_file` |
| `email` | SMTP, plain-text mail | `smtp_host`, `from`, `to`; optional `username` + `password_file` |
| `ntfy` | push notification via ntfy.sh or self-hosted ntfy | `url_file` (`https://<server>/<topic>`); optional `token_file` |

On a public ntfy server the topic name is the only secret: use a long random
one, keep the URL in a mode-600 `url_file`, and subscribe to it in the ntfy
app. Critical alerts go out at priority 5 (urgent), warnings at 4, info at 3
and resolved notices at 2.

The email sink never sends in cleartext: `tls` is `starttls` (default, port
587, refuses a server that does not offer STARTTLS), `implicit` (port 465), or
`none`, which is accepted only for a relay on localhost. Certificates are
verified. Addresses are parsed strictly and alert text is stripped of control
characters, so it cannot add headers or recipients.

Each sink takes `min_severity`: `info`, `warning` (default) or `critical`.
`dartctl monitor test-alert --config monitor.json` sends a test to every sink.

### Event severities

| Severity | Events |
| --- | --- |
| Critical | `service.suspended`, `service.terminated`, `invoice.past_due`, `service.power.off`, `ip.detached` |
| Warning | `service.cancelled`, `service.power.reboot`, `service.power.shutdown`, `refund.issued`, unknown types |
| Info | `invoice.created`, `invoice.paid`, `service.provisioned`, `service.deployed`, `service.unsuspended`, `service.power.on`, `ip.attached` |

### Setup, end to end

1. **Install on a server.** `sudo sh scripts/install.sh ./dartctl` creates the
   `dartctl` user, `/etc/dartctl`, `/var/lib/dartctl` and a hardened systemd unit.
2. **Add the token and config.** Save a read-only service key to
   `/etc/dartctl/token`, and edit `/etc/dartctl/monitor.json`
   (see `examples/monitor.json`).
3. **Add HTTPS in front of the receiver.** DartNode delivers to HTTPS only;
   `examples/Caddyfile` is a working example. Keep the receiver itself on
   `127.0.0.1`.
4. **Start it.** `systemctl enable --now dartctl-monitor`.
5. **Register the webhook.** From a machine holding a `webhooks.write` key:
   ```sh
   sh scripts/setup-webhook.sh https://hooks.example.com/dartnode/webhook /etc/dartctl/webhook-secret
   ```
   The signing secret is shown once by DartNode, so `dartctl` writes it straight
   to the secret file (mode 600, never printed). Set `secret_file` and
   `expect.webhook_url` in the config, then restart the service.
6. **Prove the path.**
   ```sh
   dartctl monitor send-test --secret-file /etc/dartctl/webhook-secret --url https://hooks.example.com/dartnode/webhook
   ```

**Docker:** `deploy/docker/Dockerfile` builds a distroless image that runs as
uid 65532. Inside a container, set `"listen": "0.0.0.0:8787"`, publish the port
on loopback only, and make the mounted secret files mode 600 and owned by
65532.

## Security

See [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
