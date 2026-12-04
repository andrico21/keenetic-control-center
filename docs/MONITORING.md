# Monitoring

kcc can export router metrics to Prometheus and forward router logs to Loki,
Elasticsearch or OpenSearch. Both are off by default and both reuse kcc's own router
sessions: there's no second poller and only one `show log` stream per router. A
profile with a read-only login polls through one read-only session per router, signed in
once, replaced when the profile changes and signed out when kcc stops.

## Prometheus metrics

Enable the exporter in `kcc.toml` ([CONFIG.md](CONFIG.md#metrics)):

```toml
[metrics]
enabled = true
bind = "127.0.0.1:9090"
```

The `/metrics` listener is plaintext and unauthenticated, so it stays on loopback unless
`allow_non_loopback = true`. Scrapes never contact a router: they render the shared
poller's cache, refreshed every `interval` (light items) and `heavy_interval` (heavy
items). Data older than three intervals is dropped and `keenetic_up` becomes 0.
Per-client series are off by default and capped by `per_client_max`; the gauge
`kcc_metrics_series_dropped` is the number of clients left out at the latest scrape. A pseudonym label is
a keyed hash of the MAC and the router that stays the same only while one kcc process
runs.

The exporter follows the router registry: a router added or removed while kcc runs (Web
UI, or `kcc router add|remove` followed by `SIGHUP`) is scraped or dropped without a
restart. `keenetic_firmware_update_available` appears once kcc has checked the router
for newer firmware (`components check-update`, at most every six hours per router, only
while its polls succeed). `kcc_web_sessions` counts signed-in Web UI sessions, sampled
every 15 seconds.

Every metric family, with its labels, is listed in [METRICS.md](METRICS.md), generated
from the registry by `cargo xtask gen-metric-docs`; a test fails when it is stale.

`/readyz` reports `audit_alive: false` while the audit writer is unavailable. A fatal
audit-writer error also terminates `kcc serve` with a non-zero status, so the shipped
Quadlet `Restart=on-failure` policy starts a fresh process instead of leaving an
unhealthy daemon running. A last audit line that a crash or a full disk cut short does
not stop that restart: the fresh process moves it to `audit.jsonl.torn-<unix-ts>` and
logs a `warn` line naming the file ("the audit log ended in an incomplete line"), and the
audit log records an `audit.repair` entry. Cross-process append-lock contention never terminates the
writer and never drops an entry: an entry whose lock stays busy is kept at the head of
the queue and retried until the lock is free, with a `warn` log line ("audit append lock
still held by another process") every round of about 25 s. Callers wait for their entry
only a bounded time: 30 s for an ordinary change, 20 s after the disarm for a management
change's recovery bracket, 5 s for a Web sign-in. A change the router applied whose entry
is still queued then is reported as done with the `audit-entry-pending` note (CLI exit
0, MCP `"audit_pending": true`, a Web success toast). When `kcc serve` or `kcc mcp
stdio` exits, the writer gets at most 5 s to write what is still queued; the count of
entries lost then is logged at `error` level ("audit entries still queued at exit are
lost"). A CLI run exits right after its change, so an entry still queued then is lost
with it.

Before it exits on a dead audit writer, `kcc serve` shuts its listener down the way
SIGTERM does: it stops accepting connections and lets the requests in flight finish and
answer, within `server.shutdown_timeout` (30 s by default). A Web request that has sent
a write to a router is never cut by the 30-second request budget or a closed browser
connection: it ends and is audited. A request on any surface (Web UI, MCP over HTTP or
stdio) that has armed a router's fail-safe timer is not cut by this shutdown either: it
still disarms the timer and reports, or reports that the timer stays armed. After the
listener has stopped, on either path, `kcc serve` waits up to 10 more seconds for such
requests, as `kcc mcp stdio` does once its input closes, and logs `requests still
closing a router fail-safe bracket at exit` with their number if any remain; their
routers then roll back on their own timers. Set the Quadlet `StopTimeout` to at least `server.shutdown_timeout` plus 57 seconds: 10 s reserved for stopping the scheduler, the bracket grace period (10 s), the job drain (30 s), the wait for queued Telegram notifications (2 s) and the audit flush wait (5 s). The unit ships 100 s: the default `shutdown_timeout` of 30 s plus 57 s and a 13 s margin.

Example scrape job:

```yaml
scrape_configs:
  - job_name: kcc
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

In the container the exporter binds inside the container and is published on host
loopback only; see [deploy/podman/README.md](../deploy/podman/README.md).

## Dashboard and alerts

- `deploy/monitoring/grafana-dashboard.json`: import it in Grafana and pick a
  Prometheus and a Loki data source (`DS_PROMETHEUS`, `DS_LOKI`) and a router. Rows:
  fleet overview, system, interfaces, Wi-Fi, clients, VPN and logs.
- `deploy/monitoring/prometheus-alerts.yaml`: rules for a router down, internet
  unreachable, high CPU, low memory, connection tracking nearly full, interface errors,
  fail-safe armed for long, configuration unsaved for a day, and a log sink dropping
  records. `prometheus-alerts.test.yaml` holds `promtool test rules` cases.

## Telegram notifications

Next to Alertmanager, `kcc serve` can send short Telegram messages itself: a router
offline (after two failed polls in a row) and back online, a router refusing kcc's
login, a failed change (saying whether the router's fail-safe timer is still armed), an
account lockout, an audit log repair or a stopped audit writer, new router firmware, a
failed job, a scheduled action that failed, did not run or was paused and, off by
default, a scheduled action that succeeded and a new unregistered device. Switch them on, pick the
events and add chats on the Web page Administration > Notifications; the Bot API
address is `[notify.telegram] api_url` in `kcc.toml`. Messages
are merged per chat within 30 seconds and paced to Telegram's limits; the self-metrics
`kcc_notify_messages_total` and `kcc_notify_dropped_total` count what was sent and lost.

While notifications are on and a router event (offline and online, refused login, new
firmware, new device) is selected, `kcc serve` polls every registered router around the
clock at the Web UI's cadence (15 s for the light items, 60 s for the heavy ones; 120 s
after a failure), whether or not anyone has the Web UI open. Only messages about
this process's own audit entries are sent: entries the CLI or `kcc mcp stdio` append to
the shared audit log are not notified. See [PRIVACY.md](PRIVACY.md) for what the
messages contain.

## Log forwarding

Router log collection is disabled by default. Enable `[logs]` and configure one or more
`[[logs.sinks]]` entries to forward the single collector stream owned for each selected
router by the long-lived `kcc serve` process; `kcc mcp stdio` does not start collectors or
sinks. Loki receives bounded `job`, `router`, and `level` labels (`level` is one of
`error`, `warning`, `info`, `debug` and `other`); process, component, and record id remain
structured metadata to avoid unbounded label cardinality. The Web UI log
page of a collected router follows the same stream (the latest 200 records, then new
ones), so log viewers add no router requests.

For Elasticsearch, install an index template matching `logs-keenetic.syslog-*` and enable
data-stream mode before using the default `logs-keenetic.syslog-default` target. The
template should map `@timestamp` as `date`, `event.id` as `keyword`, `process.pid` as
`long`, and the remaining emitted ECS fields as `keyword` or `text` according to local
search requirements. A custom `target` may select another prepared data stream.

Router log times are the router's local wall-clock time, and the router does not send its
offset from UTC. kcc therefore writes `@timestamp` as naive local time without an offset
(`2026-11-06T12:00:01`); Elasticsearch and OpenSearch read such a value as UTC. Loki
entries carry the same wall-clock digits as Unix nanoseconds. For a router whose time zone
is not UTC, the stored times are off by its offset. The log lines `kcc serve` and `kcc mcp
stdio` write themselves are stamped in UTC (`...Z`), whatever the host's time zone.

OpenSearch defaults to daily indices named `keenetic-logs-YYYY.MM.DD`. Install an index
template matching `keenetic-logs-*`, including the same timestamp and ECS mappings, and
configure rollover/retention in Index State Management. OpenSearch data streams may also
be used by setting `target` to a separately prepared stream name.

Sink credentials are read from files. Keep those files readable only by the kcc service
account. Sinks connect directly: the `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY`
environment variables are ignored. A sink connection gives up after 5 seconds and a
request after 30 seconds; an Elasticsearch Bulk reply is read up to 8 MiB. Delivery retries
connection errors, timeouts and HTTP 429 and 5xx responses, honours delta-seconds
`Retry-After`, and caps retry delays at 60 seconds. Permanent 4xx item failures are
dropped without blocking accepted items. Inspect the `kcc_log_*` Prometheus counters for received,
forwarded, retried, overflowed, and permanently rejected records.

## Data loss

Delivery is at-least-once while kcc runs: connection errors, timeouts and HTTP 429 and
5xx answers are retried with the same backoff, capped at 60 seconds. There is no disk
spool: records still undelivered at exit (after a 10-second flush, in flight or queued) are
lost and counted in `kcc_log_records_dropped_total` with `reason="shutdown"`, and records
dropped when a sink's queue (`queue_max`) overflows with `reason="overflow"`. A malformed
router record (no record id, message or timestamp) is skipped, counted once with
`sink="collector"` and `reason="parse"`, and does not hold up the records around it. Router
logs are themselves a ring buffer, so records the router discards before kcc reads them
are lost too.
