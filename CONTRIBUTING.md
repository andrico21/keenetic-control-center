# Contributing

Thanks for helping. Fork the repository, branch from `master`, and open a pull request
with focused commits. Read `AGENTS.md` and the Rust guidelines it lists before writing
Rust code; the project overlay `docs/rust-guidelines/overlays/projects/keenetic-control-center.md`
is binding. Don't edit the vendored guideline files.

## Gate G0: every change

Run from the repository root; every Rust change leaves all of these green:

```text
cargo +nightly-2026-11-22 fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo xtask allow-gate
cargo xtask profile-eq
```

## Gate G1: releases

G0 plus `cargo deny check`, `cargo audit`, `cargo vet`, `cargo machete`,
`cargo xtask lint-completeness`, `cargo xtask i18n-check`, `cargo xtask assets-check`,
`cargo xtask cancel-safety`, `taplo fmt --check`, per-library default-feature
`cargo clippy -p <crate> --all-targets -- -D warnings` and `cargo test -p <crate>`, and
the MSRV build `cargo +1.100.0 build --workspace --all-features`. A new dependency needs
`cargo vet` and `cargo deny` to pass.

CI (`.github/workflows/ci.yml`) runs these gates on every push to `master` and every pull
request against it. The release and container workflows call the same `ci.yml` first,
so a tag is built and published only after every gate passes.
`scripts/ci-local.sh` runs the same commands on a Linux host.

## Dependency cooldown

`.cargo/config.toml` sets a 3-day publish-age cooldown: `cargo add` and `cargo update`
skip versions published less than 3 days ago, and Dependabot waits the same 3 days.
Versions already in `Cargo.lock` are not re-checked, so review lockfile diffs like code.
A RUSTSEC fix younger than the cooldown takes the emergency path in the vendored core,
`docs/rust-guidelines/RUST_GUIDELINES.md` Section 10 ("Hold new dependency versions back
with a publish-age cooldown"), in one commit.

## Dependency bumps

`cargo vet` checks the root workspace (`supply-chain/`) and the xtask workspace
(`xtask/supply-chain/`) against audits imported from public sets (bytecode-alliance,
embark-studios, google, isrg, mozilla, zcash). In the commit that changes a lockfile:

1. Run `cargo vet` (and `cargo vet --manifest-path xtask/Cargo.toml` for xtask). It
   fetches the imported sets and updates `imports.lock`.
2. For each crate it reports that no imported set covers, add a targeted
   `cargo vet add-exemption <crate> <version> --criteria safe-to-deploy`, and name every
   added exemption in the commit body. Never re-create exemptions in bulk, and never
   `cargo vet certify` a crate you have not actually reviewed.
3. Run `cargo vet prune` to drop exemptions the imports now cover.

CI runs `cargo vet --locked` for both workspaces.

## Lint rules

- The workspace lint profile is strict (Clippy pedantic, nursery and most of
  restriction). `cargo xtask lint-completeness` keeps it complete.
- No `#[allow(...)]` or `#![allow(...)]` anywhere; `cargo xtask allow-gate` fails on
  one. Silence a lint with `#[expect(lint, reason = "...")]` on the narrowest item.
- No `unwrap`, `expect`, `panic!`, `println!` or `dbg!` outside tests, and no `unsafe`.
- Product code never starts subprocesses (`crates/kcc/tests/source_guards.rs`).
- Keep files under about 250 non-blank, non-comment lines; split by responsibility.
- Tests never contain real secrets or router identifiers: build dummy keys at run time
  and use documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
  and `02:` MAC addresses. A scanner test enforces this.

## Tests

- Unit tests live inline; integration tests in each crate's `tests/`, always against
  the fake router (`kcc_testkit::FakeRouter::spawn()`), never a real one.
- Live tests (`crates/kcc/tests/live_*.rs`) are ignored by default and run only with the
  `KCC_LIVE_*` variables from `AGENTS.md`, against routers marked `test_device = true`.
- Tests must not depend on timing: wait for an event or state change with a bounded
  timeout instead of sleeping.
- A test under a paused tokio clock (`start_paused = true`) serves the fake router with
  `FakeRouter::serve_local` and registers the socket with `RouterRegistry::with_local_socket`
  (or `OutboundPolicy::with_local_socket`) on Unix: loopback TCP delivers asynchronously on
  macOS and the paused clock jumps ahead of written replies. See `crates/kcc-web/tests/support/build.rs`; Windows keeps TCP.

## CI runners

kcc refuses to run with an elevated Windows token (the privilege floor in
`docs/SECURITY.md`), and GitHub's `windows-latest` runner runs every job elevated. So
the Windows leg of `ci.yml` starts `cargo test` through `.github/scripts/deelevate.ps1`,
which launches it with a non-elevated token and fails the step at once if the child is
still elevated. Never weaken the check to make a runner pass.

To iterate on one runner without the whole matrix, dispatch the `Probe` workflow with a
filtered `cargo test` (the Windows probe uses the same launcher):

```text
gh workflow run probe.yml -f os=macos-latest -f command='-p kcc-app --test platform_timing_probe -- --ignored' -f repeat=3
```

`-f token_probe=true` adds a job that prints, for each way of starting a de-elevated
child on `windows-latest`, whether its token is elevated, its integrity level, and the
groups and privileges that keep it elevated.

## Documentation checks

`cargo test -p kcc --test docs` checks the documentation:

- **Examples.** Fenced blocks tagged `bash kcc-doc-test` in `README.md` and `docs/*.md`
  run against a fake router, in document order, one fresh environment per file. Each
  block runs under `bash -euo pipefail` in a temporary directory with the built `kcc`
  first on `PATH`, a private `HOME`, XDG directories and master key, a `kcc.toml` that
  admits the fake router's loopback address, `$ROUTER_URL` set to the fake router and
  `router.pw` holding its password. A non-zero exit fails the test. Tag only commands
  that exist and work without a terminal; use `text` blocks for everything else.
- **Configuration reference.** `docs/CONFIG.md` must list exactly the keys `kcc.toml`
  accepts. The test asks the real `Config` deserializer for each table's field list, so
  a new setting without a row (or a row for a removed one) fails.
- **Links.** Every relative link and anchor in `README.md` and `docs/*.md` must
  resolve. If `lychee` is installed, `lychee --offline` runs too.
- **Firmware table.** The `hardware-verified` lines in `docs/FIRMWARE.md` must equal
  `HARDWARE_VERIFIED`.

Generated documents (`docs/MCP_TOOLS.md`, `docs/METRICS.md`) are rebuilt with
`cargo xtask gen-tool-docs` and `cargo xtask gen-metric-docs`.

## Fixtures

The fake router serves fixtures from `crates/kcc-testkit/fixtures/`. To capture a router
you own, read-only and local:

```text
cargo run -p kcc-testkit --bin kcc-capture -- --url http://192.168.1.1 \
  --password-file router.pw --allow-serial <serial> \
  --out <dir outside the repository> --identifiers-out <file outside --out>
```

`--auth-mode <auto|ndw2|ndw4>` pins how it signs in (default `auto`, the scheme the router
offers; `ndw2` and `ndw4` never fall back to the other). It refuses a router whose serial isn't
listed and only reads (`GET`, read-only `POST` commands, and one ping of the router's own address). The capture covers every read
kcc's pages and tools make, not a fixed few: the `show` resources, the `show rc`
configuration nodes (a node the router refuses is recorded as skipped with its router
error, never retried differently), the running configuration, one file per interface's
statistics, and the commands that continue over several answers (the components list and
preview, the log stream, ping). A continued item is written as a JSON array of its answers
in order: the answer to the `POST`, then each answer to the `GET`s that follow.
`manifest.json` lists every item with its file or its skipped status.

The capture includes the router's saved configuration (`startup-config.txt`, from
`GET /ci/startup-config.txt`), so a test can run the checksum rule on the shape a real
router sends. A router's file uses CRLF line endings, six leading `! $$$ ` header lines and
an `Md5 checksum` over the exact bytes after them; the capture anonymizes the commands like
the running configuration and then writes the file in that shape again, with CRLF endings,
the router's header order and a checksum computed over the anonymized bytes. Like every
capture file it is local, readable by its owner only (`0600`) and never committed. The
committed fixtures hold no such file: git stores LF only, so tests build the real shape
with `kcc_testkit::saved_config` and compute its digest at run time.

`--no-config-download` leaves out those two configuration downloads, `GET
/ci/running-config.txt` and `GET /ci/startup-config.txt`. They are file downloads, not RCI
reads, so a hardware protocol that permits the RCI reads only does not cover them, and **the
flag is the one to use unless the router's owner has permitted the configuration downloads**
for the run. With it no request whose path starts with `/ci/` is sent, and `manifest.json`
lists `running-config` and `startup-config` as skipped with the status `not-requested`: a class
of its own, since the capture was told not to ask, so it is neither an error nor a refusal by
the router (which keep `not-found` and `Rci { ident, code }`). Everything else is captured as
usual, the statistics of every interface and the paths of a `--paths-file` included, and the
anonymizer learns from the structured items as always. The self-check passes without the two
files and the replay loads the capture (`Replay::not_requested` tells the two items from ones
the router refused); `running_config()` and `startup_config()` then answer nothing, and the
`kcc-domain` checks that count the lines of the running configuration text skip with a
`live-skip:running-config-not-requested` message instead of failing.
`kcc-capture --complete` is the other mode: it walks the router's command tree through
its own `help` completion (`help` queries only, at most two a second, stopping at the first
non-200 or unexpected answer) and writes a value-free tree for `cargo xtask catalog
from-router` (see `catalog/README.md`). It runs only under the live contract of
`AGENTS.md` (`KCC_LIVE_URL`, `KCC_LIVE_LOGIN`, `KCC_LIVE_PASSWORD_FILE`,
`KCC_LIVE_TARGET_CONFIG` with `test_device = true`, `KCC_LIVE_ALLOW_SERIAL`) and keeps an
owner-only checkpoint (`--checkpoint`, outside the repository) it resumes from.

`--paths-file <file>` adds catalog read paths to the same capture, after the fixed list,
for the answers a piece of work needs that no fixed item holds (`show rc <path>` of one
family, a `show` the UI makes). A file has one path per line (`show ip hotspot`, `show rc ip
traffic-shape host`); blank lines and `#` comments are skipped, and a line is command words
only: a value or an instance name makes it unknown to the catalog and refuses the file.
`crates/kcc-testkit/capture-paths/waves-bcd.txt` is the committed list for the Wi-Fi,
segment, system, mesh, diagnostics and application work, and `run8-items.txt` names the
items of an earlier capture it must not repeat; a test checks that every line of the first
is a read on the 5.1 catalog of a KN-1811 and that none is in the second.

The file is checked before anything is read. A repeated path, a `no` form, an over-long
line or a file without a path stops the run before the router is contacted. Then each path
is validated with the router's own catalog as a `GET`, exactly as `kcc rci get` does, and a
path the catalog does not know, classes above a read or names like a fixed item stops the
whole run before any item is read: the router has seen only the sign-in and the identity
reads. The paths are read one at a time, two a second at most, in file order, and the session
is signed out at the end. A path of a short deny list is refused with the others, though the
catalog classes it as a read: `show running-config`, `show startup-config` (the whole
configuration, which the structured `show rc` subtrees replace), `show site-survey` (a radio
scan), `show self-test` and `show interface cable-diagnostics` (active tests). The anonymizer, the fidelity check, the self-check and
`--identifiers-out` run over these items together with the fixed ones, which is why they are
one capture: a name learned from the fixed items is scrubbed from a path's free text.

What a run sends, besides the sign-in and the identity reads: a `show rc` or `show sc` path
as the root item `POST /rci/ {"show": {"rc": {..}}}` (the answer is the configuration tree,
as the fixed `show rc` items are), any other path as `GET /rci/show/..`, and `show mws log`,
which the router's own page reads as a started command, as a `POST` of the path with
`{"max-lines": 20}` and `GET`s in the same session while the answer says `continued: true`
(written as an array of the answers), then a sign-out. No command that changes the router
is ever sent. A read the router refuses (`Core::Configurator`, not found, method not
allowed) is recorded in the manifest as skipped with that status, like the fixed items; a
transport error, a rejected session or an unexpected HTTP status stops the run, and nothing
is written. The fixed list stops the same way: a rejected session, a server error, a dropped
connection or a cut-off answer at any item ends the run after one best-effort sign-out when a session is still open, with exit status 1
and nothing written, so a router that refuses sign-in is not asked again for every remaining
item. An `--out` that already holds `<out>/<model>-<title>/` is refused after the identity reads
and before the first item. Each item is `<out>/<model>-<title>/<path words joined by "-">.json`, as
`show-rc-ip-static` is the item of `show rc ip static`. The live command, without the
configuration downloads (the one to use unless the owner has permitted them):

```text
cargo run -p kcc-testkit --bin kcc-capture -- --url <router origin> --login <login> \
  --password-file <password file> --allow-serial <serial> \
  --paths-file crates/kcc-testkit/capture-paths/waves-bcd.txt --no-config-download \
  --out <dir outside the repository> --identifiers-out <file outside --out>
```

and with them, which also sends `GET /ci/running-config.txt` and `GET /ci/startup-config.txt`
(the same command without `--no-config-download`):

```text
cargo run -p kcc-testkit --bin kcc-capture -- --url <router origin> --login <login> \
  --password-file <password file> --allow-serial <serial> \
  --paths-file crates/kcc-testkit/capture-paths/waves-bcd.txt \
  --out <dir outside the repository> --identifiers-out <file outside --out>
```

The anonymizer reads a member by its name and its value, not by a list of exact names. A member
named `pin`, `pwd` or `pass`, or ending in `password`, `secret`, `token`, `passphrase`, `psk`
or `key` (separators and case ignored, `rekey` excepted), is a secret; a `login`, `username`,
`identity`, `email` or `number` string becomes a `user-N` alias, the same alias for the same value,
learned and listed by `--identifiers-out`. Under any member name and in free text a PEM block,
the userinfo and the credential query values of a URL (a value that is empty or a template
placeholder, `{name}`, `${name}` or `$name`, stays: it is a service's own API template), and a
run of 32 or more Base64 characters holding a letter and a digit (Base64 of 24 or more bytes, a
hexadecimal digest or key of 128 bits or more) are replaced; the router's own `index` and
`checksum` ids, which are such a run, stay whole. A rule can make text another rule reads
differently (a learned secret inside a placeholder is no placeholder once replaced), so the
secret and name rules run again on every string until the text no longer changes, so what it
writes is a fixed point of the shape rules the self-check applies; the address rules run once,
as they write documentation addresses. A text that never settles ends the run with status 3,
nothing kept. After the files are written the self-check applies the same rules to every file again and
exits with status 3, deleting the capture, when one would still change something, whether or not
a run learned the value. What no rule can tell is a secret in plain words under an unknown
member name, a Base64 run of letters only or with a hyphen or underscore, a short code, and a
real secret that looks like a template placeholder (`password={Hunter2}`, `key=$secret`,
`token=${abc}`, forty letters in braces): it is kept and the self-check cannot see it. Look at the
shape of a new family (its keys and kinds, never its values) before a list names it.

An object key is an alias only where the router keys a map by names (users, schedules, known
hosts, proxies, the ids of the mesh Wi-Fi networks under `mws wlan` and at the root of `show mws
wlan`) or when it is exactly such a name that another answer keys a map by (the proxies of `show
ip http proxy`). A name that is also a key of the firmware (a field of any
answer of the capture, or a command word or argument name of the command catalog) is not an
alias: a user, host, proxy or schedule called `state`, `printer` or `address` refuses the capture
(exit 3), because renaming that key would corrupt every fixture built from it; rename the entry
on the router, or leave that item out. The one exception is a short generic name (a host, SSID,
user or schedule name of four or five ASCII letters, such as an interface description) that is,
spelled exactly so, a command word or argument name of the command catalog (`ssid`, `type`,
`name`, `home`): the self-check does not look for it in that key of a JSON file, where it is the
firmware's word and the anonymizer cannot rename it; it still replaces the name wherever it is
a value, and the check still refuses it as a value, as a key no command has (a profile or list the
owner named), in the manifest, and for a name of six or more characters or one that holds a
digit, a secret and a serial. A word of the firmware's vocabulary that the answers show
(a row field at three or more places, a request word, the first word of a configuration line) is
the exception: it is never learned as a name, so it is kept and the capture is not refused. A
name spelled like an alias this tool writes (`host-7`, `user-3`, `0000-0000`) is replaced like
any other, but the self-check lists no name of that shape, so the anonymizer refuses such a name
that is also a key of the firmware itself (exit 3); a name that only starts like an alias
(`host-printer`, `user-3a`) is an ordinary name. A name that is both a proxy and a user gets two
aliases, one per class (`host-N` in the proxy map, `user-N` in the user map; a `show` answer
keyed by it takes the one learned last), so do not join two items by such a key.

What the tool does not replace is refused, never delivered: a name written percent- or
plus-encoded in a URL (`My%20Phone`), a name of fewer than six characters next to a character
whose case folding adds a mark, a name that is the start of text an alias makes, or part of the
marker `<redacted>` or of an alias, and an address or MAC glued to other runs in a spelling it
does not rewrite, make the self-check refuse the capture (exit 3), or the item is listed
`not-settled` when its text never settles. The one silent rename is a firmware key that is the
only member of an object that holds an object, is no catalog word and equals a registered name:
it cannot be told from the one-entry answer of `show ip http proxy`, which must be delivered,
so it is aliased. `anon(anon(x)) == anon(x)` is not claimed for text that holds addresses,
which are rewritten once.

Captures stay local, in directories created owner-only (`0700`; the files are `0600`). The
default `--out` is the fixtures directory, so give another one for a router you don't want
to commit; `.omo/evidence/` is ignored by git. Nothing from
a capture goes into a commit, a test, a document or a comment as a value. Before
anything is written the capture is anonymized: names, MACs, addresses, serials, SSIDs and
secrets become aliases (`host-N`, `user-N`, `02:00:00:...`, documentation addresses),
and the anonymizer keeps every JSON kind (a number stays a number, a boolean a boolean).
Two checks then run on the written files and delete the capture when they fail:

- the **fidelity check** (exit code 4): every item keeps the router's own key paths and
  JSON kinds (a path or a kind that changed, a number written as text, fails it), so a
  decoder written from a capture sees the router's real shape;
- the **self-check** (exit code 3): no identifier the capture learned, in any spelling
  (case, MAC and IPv6 forms, percent-encoding), is left in any file, the manifest
  included.

`--identifiers-out` appends the learned identifiers, after a passing self-check, to a
separate file (owner-only, outside `--out`) that you keep to check later captures.

**Real-shape fixtures.** What a decoder is tested against is committed under
`crates/kcc-testkit/fixtures/<model>/real-<firmware>/<capture item>.json`: the same key
paths, JSON kinds and envelopes as the capture item, two or three rows, and **synthetic
values only** (MACs `02:00:00:00:xx:yy`, addresses from the documentation ranges, names
`host-N`, firmware `5.1.10`, small numbers); protocol tokens such as encryption names
may be copied. The fake router serves the same shapes by default (the "captured" parts of
`crates/kcc-testkit/BEHAVIOUR.md`), and tests read its raw default answers on every model
and firmware profile.

The ignored harness replays a capture through the fake router against kcc's decoders:

```text
KCC_LIVE_CAPTURE_DIR=<absolute capture dir> cargo test -p kcc-domain --test live_capture_decode -- --ignored
```

One `live_*` test per read must pass, and `live_real_shape_fixtures_match_the_capture`
compares the committed fixtures with the capture: the set of paths and kinds must be the
same (`KCC_LIVE_FIXTURE_DIR` replaces the fixture directory it compares). A few fields
exist only sometimes (a roaming station, a repeated log record, a firmware check in
progress, a UPnP mapping); the parity test allows the documented list `optional_paths` in
`crates/kcc-domain/tests/live_capture_decode/shape.rs` to be missing from one side. Any
other difference fails, so a new transient field is added there with a comment, not
ignored.

Decoders for numbers and booleans accept both the number and its text form (and the
previous shape where one alias or envelope branch keeps other firmware lines working):
a router may send a number in one session and a string in another, as the components
preview size showed.

Document simulator behaviour you rely on in `crates/kcc-testkit/BEHAVIOUR.md`, marked
`captured` where a real answer shows it and `assumed` otherwise.

## Translations

Every user-visible string lives in `crates/kcc-i18n/locales/<locale>/*.ftl` (en, ru, uk,
de, be, kk). Add the English message, run `cargo xtask i18n-gen`, add the message to
every other locale with the same variables, then run `cargo xtask i18n-check`. Details
in [docs/I18N.md](docs/I18N.md).

## Commits

Use Conventional Commits (`feat(web): ...`, `fix(rci): ...`, `docs: ...`) and update
[CHANGELOG.md](CHANGELOG.md) for user-visible changes. Report security problems
privately as described in [docs/SECURITY.md](docs/SECURITY.md).
