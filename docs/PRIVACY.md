# Privacy

kcc runs on your own host and sends nothing to its authors. This document lists what it
stores, for how long, what it never stores, and what can leave the host.

## What kcc stores

Everything lives in the state directory (`[state] dir`, default `~/.local/state/kcc` on
Linux, `%LOCALAPPDATA%\kcc` on Windows; `/var/lib/kcc` in the container), with
directories 0700 and files 0600 on Unix. "Encrypted" means sealed with the master key
(see [SECURITY.md](SECURITY.md)).

| Data | Location | Form | Kept |
|---|---|---|---|
| Router profiles added in the Web UI or CLI: name, optional display name, URL, login, managed credential path, TLS mode, tags | `routers.json` | plain JSON, no password | until you remove the router |
| Router passwords typed into the Web UI, or given to `kcc router add/edit` (file, `KCC_PASSWORD` or prompt) | `router-credentials/<id>.sealed` | encrypted with the master key, `router:<id>` as associated data | until you remove the router |
| Router login tokens and read-only polling passwords given to `kcc router add/edit` | `router-credentials/<id>.token.sealed`, `router-credentials/<id>.read.sealed` | encrypted with the master key, `router:<id>:token` / `router:<id>:read` as associated data | until you remove the router or replace the credential |
| Router profiles in `kcc.toml` and their password files | where you put them | as you keep them | as you keep them |
| Web accounts: name, role, password hash, lockout state, language | `users.json` | hash encrypted, `account:<username>` as associated data | until deleted |
| API keys: name, role, Argon2id hash | `api_keys.json` | hash only | until revoked |
| Custom roles | `roles.json` | plain JSON | until deleted |
| Configuration backups: the router's full startup configuration, secrets included | `backups/<router>/` | encrypted | pruned after each new backup by `[backups] keep_last` (50) and `max_age` (180 days) |
| Presets: captured configuration lines, secrets included | `presets/<id>.json` | encrypted | until deleted |
| Migration and preset runs: step record (no secrets), redacted plan and report, sealed source and typed passwords | `migrations/<id>/` | record and reports plain, the rest encrypted | the sealed parts (source, copied settings, passwords) of every run are deleted when the run finishes, when the router's recovery window of an unfinished apply ends, when the source or target is chosen again (passwords only), and after 24 hours without a change of the run; unchanged runs are deleted whole after 30 days; records and reports stay until then |
| Background jobs: kind, router, state, progress | `jobs/` | plain JSON | finished records are pruned after 30 days; running records are kept for recovery |
| Telegram notification settings: on/off, language, client-detail switch, events, chats (id, label, topic, silent) | `notify.json` | plain JSON | until changed |
| Telegram delivery state: when the bot token was set or refused, chats Telegram refused, the newest firmware version notified per router | `notify_state.json` | plain JSON, no client data | until changed |
| Telegram bot token | `notify/telegram.token.sealed` | encrypted with the master key, `notify:telegram` as associated data | until replaced or removed |
| Entware SSH enrolment of a router: whether SSH management is on, the port, Pending or Active, the router host it was pinned for, the pinned host key and its fingerprint, when and by whom it was enrolled; no password, no private key | `router-ssh/<id>.sealed` | encrypted with the master key, `router:<id>:ssh-state` as associated data | until Revoke, Forget here or router removal |
| kcc's own SSH private key for a router (ed25519, made at enrolment) | `router-ssh/<id>.key.sealed` | encrypted with the master key, `router:<id>:ssh-key` as associated data | until Revoke, Forget here or router removal |
| SSH probe ticket: nonce, the probed host key and fingerprint, port, who probed, expiry | `router-ssh/<id>.ticket.sealed` | encrypted with the master key, `router:<id>:ssh-ticket` as associated data | valid 5 minutes; deleted by a redeem attempt (a refused one too), replaced by a new probe, deleted with the router |
| MCP settings changed on the Web: the `[mcp]` values (toolsets, listeners, sign-in methods, identity provider issuer, audience, JWKS URL and role mappings, certificate role); no secret | `mcp_settings.json` | plain JSON | until reset to kcc.toml |
| Uploaded client CA and identity provider CA bundle (certificates, not secrets) | `mcp/mtls-ca.pem`, `mcp/oidc-ca.pem` | plain PEM, mode 0644 on Unix | until replaced |
| Dedicated MCP listener's self-signed certificate and private key (when `tls = "self_signed"`) | `mcp/dedicated-cert.pem`, `mcp/dedicated-key.pem` | plain PEM, owner-only | for the life of the state directory |
| MCP OAuth clients: client id, the name the client gave (unverified), redirect URIs, registration and last grant times, whether an admin registered it; no IP address | `mcp_oauth_clients.json` | plain JSON | a registered client without a live grant is purged 24 h after its registration or last grant; an admin-registered one until deleted |
| MCP OAuth grants: grant id, account, client, resource, creation and last token times, revoked flag, SHA-256 hashes of the current and up to 16 rotated refresh tokens, a hash of the account's password fingerprint; no access token, code or IP address | `mcp_oauth_grants.json` | plain JSON, hashes only | until the grant is revoked or its refresh token expires, then removed at the next grant |
| MCP OAuth signing key (Ed25519) | `mcp/oauth-signing.sealed` | encrypted with the master key, `mcp:oauth-signing` as associated data | for the life of the state directory |
| Scheduled actions: name, router, weekly time and zone, action, owner (account or CLI user name), state; a policy switch also names the client's MAC and the policy (configuration, not telemetry) | `schedules.json` | plain JSON | until deleted |
| Scheduled runs: slot, outcome, job id, times, who asked for a run-now, the router's configuration checksum after a change | `schedule_runs.json` | plain JSON | the last 20 runs per schedule, until the schedule is deleted |
| Audit log: time, actor, action, router, outcome, parameter names and non-secret values | `audit.jsonl` (rotated at 50 MiB) | plain, hash-chained | complete rotated files whose newest entry is older than `[audit] retention` (365 days) are pruned after rotation |

Audit pruning never splits a rotated file and removes only the oldest run of fully expired
files. The first retained entry keeps the original
`prev_hash` of the deleted prefix as an external chain anchor, and `kcc audit verify`
reports that anchor while checking every retained entry. A last audit line cut short by
a crash is moved, unchanged, to `audit.jsonl.torn-<unix-ts>` in the state directory (owner-only,
kept until you delete it), and the audit log records its name and size, never its content.
Deleting the oldest rotated files by hand is indistinguishable from retention
pruning: the chain proves the integrity of what is kept, not that nothing older ever existed.

kcc keeps no list of a router's Entware packages or services, no SSH output and no
Entware log record: they are read from the router when asked, shown, and dropped. Two
places name a package or service: the audit log records an SSH operation's name, the
package or service it named, the outcome and the output's byte count and SHA-256, never
the output; and the job record of an install or removal (`jobs/` above) names the package
until it is pruned. The Entware root password typed
to enrol is used once and never stored.

In memory only, lost on restart: Web sessions (each holds a SHA-256 fingerprint of its
account's stored password hash, which lets kcc end it when the password changes), the live traffic history (30 minutes),
poller caches, Web UI preset drafts, MCP migration plans and transient MCP presets.

Pending MCP authorization requests, their codes and the per-address registration and
authorization counters live in memory only and are lost on restart; no IP address of an
MCP client is written anywhere.

## What kcc never stores

- Plaintext web account passwords or API keys.
- Secrets in the audit log, in application logs, in error messages, or in redacted
  reports and downloads.
- WireGuard private and preshared keys, and any other secret-named member of a router
  answer. The VPN pages show the two keys as set or not set, `kcc vpn list` shows each as
  present or absent, `kcc_vpn_clients_read` shows `<redacted>` under both key members, and the generic interface reads (`kcc
  interfaces list|show`, `kcc_interfaces_read`, the interface pages) show a secret-named
  member as `<redacted>`. A role holding RevealSecrets on that router is the one
  exception, for a WireGuard connection's private key and its peers' preshared keys:
  `kcc vpn list`, `kcc interfaces list|show`, `kcc_vpn_clients_read` and
  `kcc_interfaces_read` return them to it, read from the router at that moment and never
  kept, and the Web UI's Reveal keys action shows them to it in a dialog that is never
  cached and is audited (the entry names the router and the connection, never a key).
  The CLI and MCP key reads of a role holding the permission are not audited one by one.
  Every other role gets present or absent (the CLI) or `<redacted>` (MCP), and no other secret becomes
  readable that way. A WireGuard public key, a peer's or the router's own, is not a secret: kcc
  shows it whole on the VPN pages, in `kcc_vpn_clients_read`, in `kcc vpn list` and in the
  interface reads, because you need it to configure the other end of the tunnel. The new
  public key that a migration or preset apply regenerates is listed in that run's report
  for the same reason.
- The address the router fetches an OpenVPN or WireGuard profile from (KeeneticOS 5.2): it can carry
  an access token, so all of it is a secret. kcc takes it in a write-only field of the Add tunnel
  dialog, from `--password-file`, `KCC_PASSWORD` or a hidden prompt of `kcc vpn import` (never an
  argument, so it is in no shell history or process list), or in `peer` of `kcc_vpn_clients_write`,
  holds it in protected storage, and sends it to the router once. It is in no plan, error (a router's
  answer that names it is scrubbed), log line, audit entry, tool result or page, and the router does not
  keep it: what it imported is the interface's own configuration.
- The server of a PPTP, L2TP or SSTP connection and the far end of an IPIP, GRE, EoIP or
  IPv6-in-IPv4 tunnel, which a router prints in clear and kcc treats as private endpoints. The
  Tunnels tab and `kcc vpn tunnel-list` show only whether each is set, the connections tab,
  `kcc vpn list` and `kcc_vpn_clients_read` report the server of a PPP connection as set (`peer`:
  `true`), the generic interface reads and every raw read (`kcc_rci_read`, the Web command
  explorer, `kcc` raw reads) show `<redacted>` under a text `peer` and under `tunnel.destination`,
  the configuration redaction replaces them, and a plan, an error, a log line, an audit entry and a
  tool result never hold them (the L2TP/IPsec gateway address of the connections read is the one
  `peer` text that is not the server of a tunnel connection, and the raw reads mask it too); the
  `--peer` argument of `kcc vpn tunnel-add` is the one place you type one on a command line, and
  it appears in your shell's history and process list like any argument. A connection's password
  is stored encoded by the router and is never read back, only compared as stored and different
  from the one before.
- Router data in any place other than the state directory, unless you configure log
  forwarding.

## What kcc's own logs contain

kcc's server log (`podman logs kcc`, standard error) is separate from forwarded router
logs and the audit log. A line about a router request carries the router's ID (never its
display name), the HTTP method, the RCI path with its query dropped and any value-like
segment (an address, a name, a key) written as `*`, the cause class (`connect_refused`,
`http_500`, `router_error`, `decode` and so on), the router's error identity and code
when it gave one, and the elapsed milliseconds. A line about an answer kcc could not read
adds the command and the path of the field inside the answer (array positions are
indices, never names or keys) and the kind of problem (found a number, expected a string).
Lines about the Web pages, the poller and the schedules carry the same kind of fields.

They never contain passwords, tokens, cookies or session IDs, query strings, request or
answer bodies, field values, MAC addresses or client and router names. The one exception
is the router's own refusal text of a change: the page already shows it, and kcc writes it
at DEBUG only (`kcc_web::page_kit`), with MAC addresses removed. See the Podman README's
[Troubleshooting](../deploy/podman/README.md#troubleshooting) for the log filter.

A capture made with `kcc-capture` stays on the machine that ran it and anonymizes names,
MACs, addresses, serials, SSIDs and secrets before it is written; see
[CONTRIBUTING.md](../CONTRIBUTING.md#fixtures).

## What leaves the host

- **Router requests** go only to router addresses your outbound policy admits.
- **SSH to Entware** (opt-in per router, after an administrator enrols kcc) goes only to
  the router's own address on its SSH port, if the outbound policy admits it.
- **MCP sign-in** with your identity provider fetches the provider's signing keys (JWKS)
  from the https address you configured, and a listener that checks client certificates
  may fetch the certificate revocation lists their CA names; both go through the kit's
  outbound screening. kcc sign-in sends nothing out.
- **Log forwarding** (off by default) sends router log records to the sinks you
  configure. See below.
- **Prometheus metrics** (off by default) expose router metrics to whoever can reach the
  metrics listener. Per-client series are off by default; when on, clients are labelled
  by a pseudonym unless `per_client_label` says `name` or `mac`. The pseudonym is a keyed
  hash of the MAC and the router with a random per-process key: the same on every scrape
  while kcc runs, different on each router and after each restart.
- **MCP results** go to the assistant, and from there usually to a third-party model
  provider. See below.
- **Telegram notifications** (off by default) go to the Telegram Bot API for the chats
  you configure. See below.

## What MCP may send to a model

An MCP client sees whatever its tools return: router identity, interfaces, clients
(names, MAC and IP addresses), DHCP leases, routes, firewall rules, DNS settings, VPN
peers and log lines, depending on the role and toolsets. The assistant typically
forwards these results to its model provider, whose retention policy then applies.

- Values under secret-shaped keys are replaced whole with `<redacted>`, whatever they
  hold, except the WireGuard keys that the next point lets a RevealSecrets role read. A key is secret-shaped when it contains password, passwd, passphrase,
  token, secret, API key, private key, ns3, PSK or preshared, ends in `-key`, or is
  `key`, `pin` or `community`; case is ignored and `-` counts as `_`. The Web UI masks
  raw answers by the same rule, with `********`.
- The raw tools (`kcc_rci_read`, `kcc_rci_batch`, `kcc_cli_parse`) also redact the
  secrets in every string of the router's answer, such as the lines of
  `show running-config`, unless the role holds RevealSecrets on that router. With
  RevealSecrets those strings arrive as the router sent them, stored secrets included,
  and `kcc_vpn_clients_read` and `kcc_interfaces_read` also return a WireGuard
  connection's private key and its peers' preshared keys, so give an assistant's key
  RevealSecrets only when its model may see them.
- `[privacy] redact_clients_in_mcp = true` replaces MAC addresses, client names (the
  `name`, `hostname`, `host`, `fqdn` and `alias` members of a client object) and values
  under keys that have `mac`, `hostname`, `host_name`, `ip` or `address` as a whole word
  (`ip_address` does, `description` does not), and the MAC, IPv4 and IPv6 addresses inside
  any other text, including the progress notifications of running tools. A host name
  written inside free text, such as a log line, can't be recognised and stays. The
  pseudonym is `client-` and 16 hex digits of a keyed hash whose random key lives only in
  the running process: it's stable until kcc restarts and different afterwards.
- The `entware` and `entware-ssh` toolsets return Entware's status, drives and settings,
  and package names and versions, service names and states, and the router log records of
  one service (masked without `RevealSecrets`). A package name can say what the household
  runs (a VPN server, a torrent client); the `entware-ssh` tools need `Destructive` and the
  server switch, but their results go to the model provider like any other. Enrolment, and
  with it the Entware password, is never reachable from MCP.
- `kcc_ntce_read` with `hosts` (and `kcc ntce hosts` and the traffic monitor on the Web)
  returns, for each client, the applications it used and how many bytes, and with
  `configuration` the application filter profiles and who they are assigned to; a role
  with `Read` sees them. With `redact_clients_in_mcp` the rows keep their per-application
  usage under the client's pseudonym, and a profile's `description` stays, as any
  `description` does.
- `kcc_nvox_read` with `calls` and `contacts` (and `kcc nvox calls|contacts` and the Call history
  page) returns a page of the router's call history or phone book as the router names the
  members of each row, which are phone numbers and names; a role with `Read` sees them, a page
  holds at most 100 rows, and nothing of a row is written to a log. `configuration` returns the
  SIP lines with their account names and domains and the handsets with their names; a SIP password
  and the DECT PIN are only ever reported as set. Clearing the history is a destructive change.
- `kcc_nvox_read` with `call_filter` (and `kcc nvox filters` and the Phone lines page) returns the
  numbers each SIP line blocks or admits. They are private phone numbers: a role with `Read` sees
  them, a list holds at most 64, and kcc writes no number to a log, an audit entry or a refusal (a
  message the router itself returns is not checked). The `Debug` text of a configuration read or of a
  plan operation does hold the numbers, and kcc logs neither. The Web dialogs carry a number in the
  address of the dialog, which kcc does not log.
- Limit exposure with a narrow role and router scope for the API key, and fewer
  toolsets.

## Telegram notifications

When notifications are on, `kcc serve` sends plain-text messages to the Bot API address
in `[notify.telegram] api_url` (default `https://api.telegram.org`), for the chats listed
in `notify.json`. They name routers by id and Web accounts by user name, and say what
happened: a router offline or back online, a refused login, the firmware version a router
offers, a failed change with its action and actor (`web:alice`), an account lockout and
until when, an audit log repair with the name of the file the torn entry was moved to, a
stopped audit writer, a failed job with its kind, or the outcome of a scheduled action,
which names the schedule, the router and, for a policy switch, the policy (never the
client). Telegram stores the chat history on
its own servers, where its retention policy applies, and anyone in a chat reads them.

The new-device event is off by default. When it is on, new unregistered devices are named
by a pseudonym: a keyed hash of the MAC and the router with a random per-process key, as
for the metrics. With `include_client_details` switched on they are named by their name
and MAC instead; a client's IP address is never sent. The devices kcc has seen are kept
in memory only, at most 1024 per router, and forgotten at restart. Nothing about clients
is stored for notifications: the notifier keeps on disk only the firmware version it
announced per router and the delivery state in `notify_state.json`.

## Log forwarding

Router logs can contain client MAC addresses, host names, addresses, account names, and
other operational data supplied by the router or its clients. Forwarding sends this data
to the configured external sink, where that sink's access and retention policies apply.

Set `[logs] redact_macs = true` when stable hardware addresses are not needed in the
destination. This option redacts MAC addresses before records are broadcast to subscribers
or queued for sinks. It does not remove other identifiers from free-form router messages;
operators should restrict sink access and choose an appropriate retention period.

Passwords, bearer tokens, and API keys are loaded from configured files and are excluded
from kcc `Debug`, error, and tracing output. They are still transmitted to the selected
sink as HTTP authentication material, so use HTTPS outside loopback and protect the
credential files.

`KCC_MASTER_KEY_FILE` points to the key outside the state directory. A backup or copy of
state does not decrypt itself: restore the same key separately or the sealed router
credentials and other encrypted records are permanently unrecoverable. The
`password_file`, `read_password_file` and `token_file` paths of `kcc.toml` routers are
never imported by this store. The files given to `kcc router add/edit`
(`--password-file`, `--token-file`, `--read-password-file`) are read once and may be
deleted afterwards; kcc never deletes or rewrites them.

Records queued for a sink are kept in memory only (up to `[logs] queue_max` per sink)
and are lost at exit or on overflow.
