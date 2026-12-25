# Keenetic Control Center (kcc)

kcc manages Keenetic and Netcraze routers through their RCI HTTP API. It's one binary
with three front ends that share the same accounts, permissions, audit log and change
workflow:

- a **Web UI**, the main interface: fleet dashboard, clients, DHCP, segments, network
  and Wi-Fi, routing, NAT, firewall, DNS, VPN, system pages, configuration backups,
  presets, migration between routers, a command explorer, user, role and API-key
  administration, Telegram notifications and weekly scheduled actions (client policy
  switch, preset, backup, reboot), Entware (drive preparation, guided setup and, over
  SSH, its packages and services) and the administration of MCP sign-in, connections and
  listeners;
- an **MCP server** (Streamable HTTP, signed in with API keys, kcc accounts, your own
  identity provider or client certificates, or stdio) for AI assistants;
- a **command-line interface** (`kcc --help`).

kcc is unofficial and is not affiliated with Keenetic Limited or Netcraze.

![Fleet dashboard](docs/images/dashboard.png)

More screenshots: [clients](docs/images/clients.png), [network](docs/images/network.png),
[firewall](docs/images/firewall.png), [DNS](docs/images/dns.png),
[system](docs/images/system.png), [presets](docs/images/presets.png),
[migration wizard](docs/images/migration.png), [audit log](docs/images/audit.png).
The [user guide](docs/USER_GUIDE.md) walks through every page.

## Supported firmware and models

| Firmware line | Tier |
|---|---|
| 5.2 | `documentation-based` (own command catalog, with the router-only commands a KN-1811 on 5.2.2 lists) |
| 5.1 | `hardware-verified` |
| 5.0 | `documentation-based` |
| 4.3 LTS | `documentation-based` |
| Older than 4.3 | `unsupported` |

`documentation-based` lines are built from the official command reference manuals and
tested only against the router simulator in `kcc-testkit`. The owner-run live suites
haven't run; the only hardware exercised so far is one KN-1811 on 5.1.10, read-only (see
[Confirmed on hardware](docs/FIRMWARE.md#confirmed-on-hardware)). Details, and what
differs between lines, are in [docs/FIRMWARE.md](docs/FIRMWARE.md).

Models come from the official manuals (catalog in [catalog/](catalog/README.md)). The
simulator models KN-1811, KN-1010, KN-3810 and NC-3013. Netcraze models map to their
nearest Keenetic hardware family; that mapping is unverified on Netcraze hardware.

## Install

**Release archives.** Download the archive for your platform from the GitHub releases
page and check it against `SHA256SUMS`:

```text
sha256sum -c SHA256SUMS --ignore-missing
```

Each archive holds the `kcc` binary, the licenses, this file and `kcc.example.toml`, a
sample configuration listing every kcc setting with its default.

**Container.** The OCI image runs as UID 65532 on a distroless base under a seccomp
allowlist. [deploy/podman/README.md](deploy/podman/README.md) covers rootless Podman,
secrets, volumes, the Quadlet unit and the seccomp profile.

**Privilege floor.** kcc refuses to run as root, under sudo or elevated on Windows: it
exits with code 77 before doing anything else. On Linux it also drops every capability
and sets `no_new_privs`. A process whose only root identity is group ID 0 (as in some
container platforms) starts with a warning. Run it as an ordinary user.

## Quick start

1. Create `kcc.toml` in the config directory (`~/.config/kcc/kcc.toml` on Linux). kcc
   contacts only routers inside `[outbound] allowed_networks`:

   ```toml
   [outbound]
   allowed_networks = ["192.168.1.0/24"]
   ```

   Both `allowed_networks` and `allowed_suffixes` are empty by default, so a fresh
   install refuses every router until you name its network. `kcc router add`,
   `kcc router test`, the Web UI's router form and every command on a router from
   `[[routers]]` then say which setting to change and show the router's address, and
   `kcc serve` logs one warning at startup when routers are configured but both lists
   are empty.

2. Create the first administrator and add a router. The examples in this repository
   use `$ROUTER_URL` for the router address (for example `http://192.168.1.1`) and a
   file `router.pw` holding the router's admin password. Only you may read it: kcc
   refuses a secret file that group or others can read. Create it owner-only, for
   example:

   ```text
   umask 077
   printf '%s\n' 'the-router-password' > router.pw
   ```

   Then:

   ```bash kcc-doc-test
   kcc admin init
   kcc router add home --url "$ROUTER_URL" --login admin --password-file router.pw
   kcc router test --router home
   ```

   `kcc admin init` prints the administrator's password once; you change it at the
   first login. `kcc router add` seals the password under the master key and keeps no
   reference to `router.pw`, so you can delete the file afterwards. A login token
   (`--auth token --token-file <file>`) and a read-only polling login
   (`--read-login <name> --read-password-file <file>`) are sealed the same way.

3. Start the server and open <http://127.0.0.1:8443/ui/> in a browser:

   ```text
   kcc serve
   ```

Routers can also be added in the Web UI (Dashboard, Add router), with the same
password, token and read-only login options, sealed the same way. Plain HTTP is
accepted only on loopback; any other listener needs TLS
(`kcc tls self-signed --host <name>` writes a certificate pair) or an https
`public_url` behind a trusted proxy. Every setting is described in
[docs/CONFIG.md](docs/CONFIG.md).

## Command line

The CLI reads the same `kcc.toml` and state directory as the server. Writes run
through the same change workflow as the Web UI (backup, conflict check, read-back,
audit) and never save unless you ask:

```bash kcc-doc-test
kcc info
kcc clients list
kcc interfaces list
kcc interfaces description Bridge0 "Home network"
kcc config state
kcc config save
kcc backup create --reason before-upgrade
kcc backup list
kcc catalog search "ip route"
kcc show version
kcc --json info
kcc audit verify
```

Global options: `--router <id>` picks the router when more than one is configured,
`--json` prints one JSON document, `--lang` picks the output language (`en`, `ru`, `uk`,
`de`, `be` or `kk`; without it `KCC_LANG`, `LC_ALL` or `LANG`, else English). Changes that
can cut kcc off from the router need `--yes`; destructive ones need
`--confirm-destructive <router-id>`. Settings copy and migration commands are in
[docs/MIGRATION.md](docs/MIGRATION.md).

`kcc router add` and `kcc router edit` take the router's credentials as input only:
`--password-file`, `--token-file` and `--read-password-file` are read once and sealed
(without a file, `KCC_PASSWORD` or a hidden prompt supplies the secret;
`KCC_PASSWORD` stands in for one secret per command only). `--auth`
picks `auto`, `ndw2`, `ndw4`, `token` or `digest`. On `router edit`, `--new-password`,
`--new-token` and `--new-read-password` replace a credential and `--clear-read-login`
drops the read-only login; changing the URL, login or TLS pin needs the password or
token again in the same command and drops the read-only login unless it is given again.

## Entware

Entware is a package system that runs from a drive on Keenetic and Netcraze routers.
Whether a router can run it, and why not, is on System > Entware and in `kcc entware
status`. kcc prepares the drive, installs Entware and, if you allow it, manages its
packages and services:

```text
kcc entware status
kcc storage initialize Media0 --confirm-destructive <router-id>
kcc entware setup --drive <label>:/ --confirm-destructive <router-id>
kcc entware set chroot off
kcc entware ssh probe --confirm-destructive <router-id>
kcc entware packages install nano --confirm-destructive <router-id>
kcc entware services restart S51dropbear --confirm-destructive <router-id>
```

Preparing a drive wipes it, and the guided setup is a background job that restarts the
router and leaves the change applied on the router but not saved to the startup configuration until you save it. Packages and services are
reached over SSH, which kcc does not use until an administrator holding `Destructive` on
the router enrols it: kcc reads the router's Entware host key, you compare its
fingerprint out of band, and the Entware root password then installs kcc's own key and
is never stored. Nothing over SSH works while `opkg chroot` is on. The same actions are
on the Web UI (System > Entware) and over MCP in the `entware` and `entware-ssh`
toolsets (the SSH tools need `Destructive` on the router; enrolment is never offered
over MCP). The trust model is in [docs/SECURITY.md](docs/SECURITY.md) and the
page-by-page steps in [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

## MCP for AI assistants

Two transports serve the same tools ([docs/MCP_TOOLS.md](docs/MCP_TOOLS.md)):

- **stdio**: set `[mcp] stdio_enabled = true`; the client starts `kcc mcp stdio`. The
  local identity gets the role in `[mcp] stdio_role` (default `viewer`). When stdin
  closes, or on SIGTERM or SIGINT, it finishes open change brackets and flushes the
  audit log before it exits, as `kcc serve` does.
- **HTTP**: `kcc serve` answers on `/mcp` and needs an API key in an
  `Authorization: Bearer` header. Create one per assistant; the key is printed once:

  ```bash kcc-doc-test
  kcc apikey create claude --role viewer
  ```

- **kcc accounts**: a listener with `[mcp.auth.main] oauth = "kcc"` lets an MCP client
  sign in through your browser with a kcc account. kcc is its own OAuth 2.1
  authorization server: the client registers itself, you approve it on a consent page,
  and every MCP call runs with the account's current role, so a role change, a disabled
  account or a revoked connection applies at the client's next call. It needs an issuer,
  that is a DNS name in `[web] public_url` or a loopback main listener (then
  `localhost`); an IP address alone does not work. Connections are listed and revoked
  on Administration > MCP > Connections and with `kcc mcp connections`
  ([docs/USER_GUIDE.md](docs/USER_GUIDE.md)).
- **A dedicated port**: `[mcp.dedicated] enabled = true` runs a second listener that
  serves `/mcp` only (no Web UI, no metrics), by default on `127.0.0.1:8444`, with its
  own sign-in methods in `[mcp.auth.dedicated]`; `[mcp] endpoint` picks `main`,
  `dedicated` or `both` as the listener that serves MCP.
- **Client certificates**: over TLS a listener can also admit MCP clients by a
  certificate from a CA uploaded on the Web (Administration > MCP):
  `[mcp.auth.main] mtls = "optional"`, or `"required"` on the dedicated listener only
  (the main listener serves the Web UI). Such a client gets `[mcp.auth.mtls]
  default_role` and is audited as `mtls:<common name>`. Desktop clients rarely support
  client certificates, and a browser holding one from that CA may show a certificate
  picker while `optional` is on.
- **Your identity provider**: a listener with `[mcp.auth.main] oauth = "external"`
  accepts the access tokens of an OpenID Connect provider (Keycloak, Authentik and
  similar) configured in `[mcp.auth.oidc]`; its groups or scopes map to kcc roles and
  callers are audited as `oidc:<name>` ([docs/USER_GUIDE.md](docs/USER_GUIDE.md)).

API keys work on every listener whatever else is switched on; no setting turns them off.

Claude Code:

```text
claude mcp add kcc -- kcc mcp stdio
claude mcp add --transport http kcc http://127.0.0.1:8443/mcp --header "Authorization: Bearer <key>"
```

Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.kcc]
command = "kcc"
args = ["mcp", "stdio"]
```

Cursor (`.cursor/mcp.json`):

```json
{ "mcpServers": { "kcc": { "url": "http://127.0.0.1:8443/mcp", "headers": { "Authorization": "Bearer <key>" } } } }
```

Write tools appear only when the role allows them and the toolset is enabled in
`[mcp] toolsets`. Destructive tools, and raw changes to management settings, also need
`[mcp] allow_destructive = true` and `confirm: true` in the call; this server switch
stays required even for a role that holds `Destructive`. The `entware-ssh` toolset (Entware
packages and services over SSH) counts every operation, reads included, as destructive;
the SSH enrolment itself is never offered over MCP. While `kcc serve` runs, the
`[mcp]` settings can also be changed on the Web (Administration > MCP, permission
ManageMcp): a value set there wins over kcc.toml, an environment variable or
`[mcp] locked` wins over the Web, and a change that reduces safety asks for the
administrator's password again ([docs/CONFIG.md](docs/CONFIG.md)). Applying a migration or preset
needs no server switch, but rolling it back does, and needs `Destructive` too. What an assistant may send to its model provider is
described in [docs/PRIVACY.md](docs/PRIVACY.md).

## Safety model

- **Permissions.** Built-in roles `viewer`, `operator` and `admin`, plus custom roles
  with router scopes. The Web UI, MCP and the CLI check the same permission before any
  router request. Migration, preset and settings-copy applies need `Read`, `Migrate`,
  `Write` and `Save` before any router request; a recovery timer you ask for around a
  change is authorized by that change's own permission. The built-in `operator` can
  apply these operations and finish them by keeping or saving the changes.
  `Destructive` is needed only for a rollback finish, a component install, a raw
  restore of a saved configuration, and explicit timer control (`kcc config failsafe
  arm|rollback`, the keep-alive and the Web UI's standalone rollback).
  The notification and scheduled-action pages need `ManageNotifications` and
  `ManageSchedules`, which only the built-in `admin` holds. A scheduled action also needs
  its action's permissions on its router: a policy switch or backup `Write`, a reboot
  `Destructive`, a preset `Read`, `Migrate`, `Write` and `Save` on the target (plus
  `Read` and `Migrate` on its source router when it names one).
- **Scheduled actions run as their owner.** Before every run kcc reads the owner's
  account and role again; a missing, disabled or out-of-scope owner, or a role that lost
  a permission of the action, pauses the schedule and nothing reaches the router.
  Scheduled changes are applied on the router and never saved to the startup configuration, so a reboot undoes them; the messages about
  policy and preset runs say so.
- **Change workflow.** Each write takes a per-router lease, makes an encrypted backup of
  the startup configuration, refuses if someone else changed the router in between,
  verifies the result by reading it back and appends a hash-chained audit entry.
- **No reboot timer unless you ask.** kcc never arms the router's fail-safe timer (or a
  scheduled reboot) on its own: when it fires, the router reboots and drops every change not
  saved to startup, unrelated half-finished work included. Changes that can cut kcc off ask
  for confirmation; you may then opt in per operation (the checkbox in the Web
  confirmation, `--fail-safe` on the CLI, `fail_safe: true` over MCP). Without it, a change
  that cuts access stays until the router is power-cycled. A timer you set on the router
  yourself is never disabled, re-armed or extended by kcc. Scheduled actions and account
  creation never use a timer. Moving, closing or redirecting the HTTP or HTTPS listener
  kcc's router URL uses is refused: change it on the router, then the URL in kcc.
- **Nothing is saved implicitly.** A change is applied on the router now (its running
  configuration, effective at once) and a reboot undoes it until you save it to the
  startup configuration, a separate, explicit step. Operations the router saves itself
  say "Applied and saved to the startup configuration at once".
- **Secrets stay out of output.** Reports, logs, audit entries and MCP results carry
  redacted values; revealing a secret needs the `RevealSecrets` permission. The Web
  UI's WireGuard Reveal keys action is audited (`web.wireguard_reveal`); the CLI and MCP
  key reads of a role holding the permission are not audited one by one. Router answers shown by `kcc show`, `kcc rci`, the MCP raw read tools and the
  Web command explorer are redacted the same way unless the role holds `RevealSecrets` on
  that router.
- **Managed router credentials are sealed.** Every router password, login token and
  read-only polling password given to the Web UI or to `kcc router add/edit` (from a
  file, `KCC_PASSWORD` or a prompt) is encrypted under the master key in
  `<state>/router-credentials/<id>.sealed`, `<id>.token.sealed` and `<id>.read.sealed`;
  the input file can be deleted afterwards. Back up `master.key` separately; state
  cannot recover these credentials without it. Only `kcc.toml` routers keep reading
  their operator-managed `password_file`/`token_file`/`read_password_file`.

The threat model is in [docs/SECURITY.md](docs/SECURITY.md).

## Limitations

- Hardware evidence is one KN-1811 on 5.1.10, read-only: the read pages were exercised on it
  and no change was run by the owner-run live suites; every other model and line is known
  from the manuals and the simulator. See [docs/FIRMWARE.md](docs/FIRMWARE.md).
- kcc refuses to change the password of the router accounts it logs in with (the
  profile's login and its read-only login) and sends nothing to the router; under an API
  token profile, which names no login, it refuses every router-account password change. Change that password on the router, then run
  `kcc router edit <id> --new-password`. Migrations and presets change it only when you
  supply the new password, in their management phase (see docs/MIGRATION.md).
- API keys and accounts changed with the CLI (`kcc apikey create|revoke`,
  `kcc user disable`, `kcc user passwd`) reach a running `kcc serve` within about
  2 seconds, the time between its checks of the state files; changes on the Web UI
  administration page apply at once. The same checks follow the notification settings
  (`notify.json`, the sealed bot token) and `schedules.json`.
- Scheduled actions run only while `kcc serve` runs; the CLI never starts them. A slot
  more than 2 minutes late (for example the server was stopped) is skipped and
  reported, not run afterwards, and a router busy with another change is tried again
  every minute for 10 minutes. `kcc scheduled run-now` runs in the CLI process and sends
  no Telegram message.
- Telegram notifications cover the events of the `kcc serve` process: a change or audit
  entry made by the CLI or `kcc mcp stdio` is not announced.
- OpenVPN credentials can't be written (the 5.1 catalog has no command for them); IPv6
  access lists, bindings and pinholes are changed through the planners the Web, the CLI and MCP
  share, but the `no` form of an IPv6 rule and binding is taken from kcc's catalog overlay and is
  unchecked on hardware.
- MCP migration plans, transient MCP presets and unsaved preset drafts in the Web UI live
  in memory and are lost on restart. A router timer you asked for still rolls the router back.
- Wide tables scroll sideways on phones without a visual cue.
- A change of the MCP sign-in or dedicated-listener settings restarts the listener it
  affects: while the main listener restarts, the Web UI is unreachable for up to
  `server.shutdown_timeout` plus 10 seconds (Web sessions stay signed in), and open MCP
  sessions on that listener drop. Its `rmcp_server_kit_*` metrics restart from zero; the
  `kcc_*` series continue.
- Revoking a kcc sign-in connection, disabling an account or changing its role or
  password cannot recall an access token already issued (it is a signed token that lives
  15 minutes by default); kcc refuses every call that token makes from the next call on,
  and the client's refresh stops at once.
- Signing in with a kcc account needs an issuer: a DNS name in `[web] public_url`, or a
  loopback main listener, which uses `localhost`. With only an IP address the MCP page
  refuses it and says why.
- Desktop MCP clients rarely support client certificates. On a main listener with
  `mtls = "optional"`, a browser that holds a certificate from the uploaded CA may show
  a certificate picker when it opens the Web UI, and a browser that presents a
  certificate from another CA is refused during the TLS handshake, the sign-in page
  included. If browsers hold such certificates, keep client certificates off the main
  listener: the dedicated listener serves no Web UI.
- Browser-based MCP clients, such as the web UI of the MCP Inspector, cannot sign in
  with a kcc account: the server refuses them at `/oauth/token` by the Origin check.
  Native clients (Claude Code, Codex, Cursor, VS Code) are not affected.
- Entware's status read ran on a real router; its drive preparation, guided setup, SSH
  enrolment, packages and services, and the sign-in methods above have been run only
  against the fake router, a fake Entware SSH server and local fake identity providers.
  The owner-run suites
  `live_entware_probe`, `live_entware_setup` and `live_entware_ssh` check the Entware
  facts on a test router, and [docs/BACKLOG.md](docs/BACKLOG.md) lists what stays
  unverified.
- Entware management over SSH is opt-in per router: nothing connects until an
  administrator with `Destructive` enrols kcc (Web or CLI only, never MCP), the host key
  is pinned from then on, and kcc refuses every SSH action while `opkg chroot` is on,
  because chroot changes the paths kcc relies on.

[CHANGELOG.md](CHANGELOG.md) lists what exists today.

## Documentation

- [docs/USER_GUIDE.md](docs/USER_GUIDE.md): every Web UI area.
- [docs/MIGRATION.md](docs/MIGRATION.md): presets, settings copy and migration.
- [docs/CONFIG.md](docs/CONFIG.md): every `kcc.toml` key.
- [docs/SECURITY.md](docs/SECURITY.md): threat model and reporting.
- [docs/PRIVACY.md](docs/PRIVACY.md): what kcc stores and sends.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): crates, data flow, change workflow.
- [docs/MCP_TOOLS.md](docs/MCP_TOOLS.md): MCP tools.
- [docs/MONITORING.md](docs/MONITORING.md) and [docs/METRICS.md](docs/METRICS.md):
  Prometheus metrics, dashboards, alerts and log forwarding.
- [docs/FIRMWARE.md](docs/FIRMWARE.md): firmware support tiers.
- [docs/BACKLOG.md](docs/BACKLOG.md): what is unverified on hardware and the open follow-ups.
- [docs/I18N.md](docs/I18N.md): languages and translation workflow.
- [CONTRIBUTING.md](CONTRIBUTING.md), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
