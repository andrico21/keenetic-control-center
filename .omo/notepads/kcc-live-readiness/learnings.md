# kcc-live-readiness: learnings (append-only; CI lessons, gotchas, conventions discovered while executing)

Public repository: never write the owner's router id, address, host, network, serial, MAC, name, SSID or any captured value here (the leak scan `python3 /home/andrico/kcc-live-scan.py staged` runs before every chore(omo) commit).

## [2026-11-26] Executor notes carried over from the review
- Leak scan hit blocks the commit; no override. If a learned identifier is an ordinary word that new code legitimately contains, stop and ask the owner; never weaken the scan.
- Todo 28: one test for Stop in session-continuation mode (dedicated session signed out, no DELETE sent). The new Web continuation-ping test must not use `#[tokio::test(start_paused = true)]` with the loopback fake.
- Todo 9: its evidence log should also show the schedule-eligibility (`kcc`) and telemetry (`kcc-app`) tests.

## [2026-11-26] Todo 7 lint gotchas
- Clippy here denies `non_ascii_literal` in tests too: Cyrillic test strings go in a `const` written with `\u{...}` escapes. A doc comment's first paragraph longer than ~2 lines trips `too_long_first_doc_paragraph`; split it with a blank `///` line. `return_and_then` fires on `.first().and_then(..)` as a closure's tail.
- A manual 1 MiB stack check of a CLI path: run the built `kcc-target-l<N>/debug/kcc` through `sh -c 'ulimit -s 1024 && exec "$0" "$@"'` with `env -i`, `KCC_MASTER_KEY_FILE` (32-byte 0600 file), and `[outbound] allow_loopback = true` in kcc.toml.

## [2026-11-26] Todo 1 gotchas
- hyper 1.12 server panics in debug builds (`payload claims content-length of N, custom content-length header claims M`) when a handler sets a Content-Length that differs from a body with an exact size; and a stream body that ends early makes hyper drop the connection WITHOUT flushing the buffered head, so the client sees "closed before answering", not a cut body. The fake's `cut_body` therefore cuts at the socket (`connection_fault::Stream` writes the head plus 8 body bytes of a correct answer, then fails the write).
- Per-connection fake faults: `axum::serve(listener, app.into_make_service_with_connect_info::<connection_fault::Wire>())`, where `Wire: Connected<IncomingStream<'_, Listener<L>>>` returns the stream's own switches (`stream.io()`); handlers read `ConnectInfo<Wire>`. The in-process `FakeRouter::router()` has no `ConnectInfo`, so wire faults only act over a socket.
- rustls failures reach reqwest callers inside `io::Error` (`io::Error::get_ref()` holds the `rustls::Error`; its `source()` skips it). TLS to a plain-HTTP port gives `rustls::Error::InvalidMessage` -> `Tls(Handshake)`.
- A connection the server closes after reading the request surfaces as `hyper::Error::is_incomplete_message()` -> `ClosedBeforeAnswer`; a cut body surfaces as an `UnexpectedEof` io error inside a body error, which `classify` would call `ConnectReset`, so body reads map chunk errors to `BodyInterrupted` themselves (engine/body.rs, testkit capture.rs).
- The path rule `^[A-Za-z][A-Za-z0-9_-]{0,63}$` shows name-like map keys (a key like `SECRET-VALUE-7` stays visible); router name-keyed objects must go through the planned `keyed_rows` helper, never be decoded as maps.
- clippy here denies `module_name_repetitions` (hence `diag::answer`/`diag::collapse`), `unnecessary_box_returns` (expect with reason on `DecodeDetail::new` and `not_json`), `wildcard_enum_match_arm` on foreign non_exhaustive enums (use `matches!` chains), and struct patterns with `..` (name the fields `: _`).
- Todo 6 landed in worktree live-6: gates green (fmt, clippy -p kcc-web -p kcc, QA, dashboard, docs, doc, allow-gate, no_secrets, windows+macos checks).

## [2026-11-26] Todo 4 learnings
- `RciClient::show` falls back to `POST /rci/show/<path>` after a GET 404/405; the capture now uses `RciClient::get` for every Show item so it never sends a show POST (the fake answers 404 for several show paths without fixtures, which used to trigger the POST).
- Clippy in this repo rejects `|| async move {..}` closures (`closure_returning_async_block`): take `F: AsyncFnMut() -> T` and pass `async || ..`.
- Integration tests that run a workspace binary need `#[expect(clippy::disallowed_methods, reason = ..)]` on the spawning fn (clippy.toml forbids `Command::new`/`output`); `env!("CARGO_BIN_EXE_<bin>")` works even with `test = false` on the bin.

## [2026-11-26] Orchestration lessons (wave 1)
- Finished worker sessions are deleted about 10 minutes after they end (background_task cleanup); the completion notifications arrive batched when ALL tasks finish. A worker's final message can be lost, so workers also write their DoneClaim to `.omo/evidence/claim-task-<N>-kcc-live-readiness.md` (rules file).
- Landing order per todo: independent verifier confirms, orchestrator reviews the diff, commit, rebase onto master, gate G0, fast-forward, push, CI watch.
- The `programming` skill stopped resolving mid-run (plugin cache path changed); fix workers were dispatched without it, with the rules file carrying the same rules.
- Round 1 verifiers found real holes in every W1 todo (privacy self-check leaks in todo 4; weak tests elsewhere); keep verifying each todo independently and re-verify narrowly after fixes.

## [2026-11-26] Todo 1 fix round
- Now pinned by tests in crates/kcc-rci/tests/diagnostics.rs: `expected` is the text after the LAST `expected ` (router text containing it stays out; `router_text_with_the_word_expected_stays_out`) and is cut at 80 chars (`a_long_expected_list_is_cut`). Both proven RED by scratch mutations (split_once, EXPECTED_CHARS=100000), answer.rs restored byte-identical.
- Doc lines fixed: deploy/podman/README.md:275 (new Display text), docs/BACKLOG.md:284 ("RCI request failed" -> "an RCI error"), crates/kcc/tests/cli/failures.rs:1 comment.
- Todo 7 fix: `stored_label_must_already_be_canonical` (router_labels.rs) hand-writes routers.json with an untrimmed, blank and empty label and expects InvalidProfile starting with "label"; it kills the mutant `rules::check` using `label::parse(name).is_err()`.

## [2026-11-26] External cross-check: the public `keenetic-rci` crate (hexqnt/keenetic-rci 0.1.1, MIT OR Apache-2.0)
Reference only: no code is copied and no dependency is added. Local copy of its source for grep: `/home/andrico/ref-keenetic-rci/keenetic-rci-0.1.1/` (fixtures in `tests/fixtures/`, continuation in `src/client.rs` `NetworkTestSession`). It targets KeeneticOS 5.0+ and was tested on KN-2311, KN-3810 and KN-3811, so it is evidence from other models than ours.
- Confirms our captured shapes on other models: `show ip hotspot` `{"host":[...]}` (`interface` object `{id,name,description}`, `rxbytes`/`txbytes`, `first-seen`/`last-seen`, `dhcp.expires`, `ap`, `txrate`), `show ip dhcp bindings` `{"lease":[...]}`, `show associations` `{"station":[...]}`, `show ipv6 route` `{"route6":[...]}`, `show ip arp` and `show ip route` bare arrays, `show usb` `{"device":{<id>:{...}}}` (`no-led` is an empty-string presence marker), `show media` keyed by media name with a `partition` map and string sizes, `show mws member` an array.
- `show mws member` answers `{}` (an empty object) when there are no extenders: todo 15 must accept `{}` for the member list too, not only for `show mws associations`.
- Continuation protocol confirmed: POST starts, `GET` of the same endpoint polls, `continued: true` while more follows, empty continued chunks are skipped, the first POST answer is the first chunk. Endpoints `tools/ping`, `tools/ping6`, `tools/traceroute`, `tools/iperf3`; request keys `host`, `count`, `packetsize`, `sequence-id`, `source`, `tos`, `ttl`.
- Difference to the plan (plan wins, scope unchanged): the crate cancels a running command with `DELETE /rci/<endpoint>` (returns the unread output) while todo 28's `stop()` signs the dedicated session out and sends no DELETE. A DELETE of a command kcc started on kcc-diag would need the owner's consent (the hardware protocol does not allow it on the owner's router); record as a follow-up idea, do not implement now.

## [2026-11-26] Todo 1 round 3: doc fix verification
- The D3 defect from verifier round 2 was real: `deploy/podman/README.md:275` claimed seccomp-refused getsockopt returns "connection refused", but the code path is:
  - Seccomp EPERM (defaultErrnoRet 1) → tokio's take_error() fails with `io::ErrorKind::PermissionDenied`
  - `diag.rs::io_cause()` has no PermissionDenied arm, returns None
  - Falls through to `flagged()`, which returns `ConnectOther` by default
  - Display of `ConnectOther` is "could not connect" (line 119)
- Fix: change line 275 from the master version ("RCI transport failed") to the correct text: `"connection to the router failed: could not connect"`
- Verification: `kcc --test docs` passed 9/9 (exit 0); only README.md changed in this round; no other doc claims the wrong text for the seccomp case

## [2026-11-26] Todo 2 learnings
- A red run started while edits continue picks up the edited sources once the build slot frees (the slot wait can be minutes): for a clean red, put the base versions back (`git show HEAD:<file> > <file>`, no git state change), run, then restore.
- Clippy here flags `tracing::field::debug` / `tracing::subscriber::set_default` written as paths (`absolute_paths`): import them. `matches!(x, Err(E::V { .. }))` trips `rest_pattern_accessible_field` in tests too.
- tracing fields that must appear only sometimes: pass an `Option` (`query = flag.then_some(true)`, `content_length = response.content_length()`); `None` records nothing in the fmt output.

## [2026-11-26] Todo 11 learnings
- askama 0.16 passes a `String` field to a template method taking `&str` fine: `{{ router_name(router) }}` compiles against `fn router_name<'n>(&'n self, id: &'n str) -> &'n str` on the `Localize` trait.
- clippy here denies `shadow_unrelated` (a `let named` beside an extractor `Query(named)`) and `cognitive_complexity` > 25 (the router create handler needed `new_id` and `undo_create` helpers once the id derivation was added).
- `kcc` server_notify tests live in the kcc LIB (`cargo test -p kcc --lib server_notify`), not `--bin kcc` (that runs 0 tests).

## [2026-11-26] Todo 3 gotchas
- `crates/kcc-domain/tests/profile_coverage.rs` fails any kcc-domain test suite that never iterates `support::PROFILES`: every new kcc-domain suite loops `for firmware in PROFILES` (or is listed in `SINGLE_PROFILE` with a reason).
- The decode deduper is process-wide: a test that hits the same (router id, resource, problem kind) twice sees one WARN; give each test its own log id (`with_log_id`).
- `kcc serve_scheduled::a_started_run_is_reported_interrupted_once` timed out once (90 s) in a full `--workspace` run under host load and passed alone in 0.41 s: load flake.
- Removing a now-unused `DomainError` import breaks rustdoc intra-doc links in that file; write them `[`crate::DomainError::X`]` (precedent: routing/read.rs).

## [2026-11-27] Todo 9 learnings
- Thread-local tracing capture (`set_default`) is flaky in a multi-test binary: with at most one live dispatcher tracing decides a callsite's interest from the first thread that reaches it (JustOne rebuilder), so another test thread without a subscriber can disable the callsite for everyone. `kcc_testkit::log_capture::start()` keeps two permanent dispatchers alive; use it instead of a private `Captured`.
- `tracing` string fields log quoted when recorded as plain `&str` (`router="home"`); use `%` for unquoted values.
- `kcc-cargo` can wait many minutes for a slot, even for fmt; run it detached, and never `rm` a log that a detached job redirects into.

## [2026-11-27] Todo 8 learnings
- `cargo xtask i18n-check` fails on a message no code or template names: removing the last use of a key means deleting it from all six locales and re-running `i18n-gen`.
- `ReadProblem: From<MessageKey>` lets a `Result<_, ReadProblem>` function keep `?` on old `MessageKey` errors (store failures, parse errors) unchanged.
- Askama macros in `partials/kit_macros.html` can call the page's `Localize` methods (`t_read`) and other macros of the same file (`details(..)`); an inline `source =` template can `{%- import "partials/kit_macros.html" as kit -%}` too.
- A show resource the fake must answer 404 for by GET and POST: `FaultInjection::show_absent(path)` (the POST fallback otherwise hides a GET 404).

## [2026-11-27] Process lessons (waves 1-3)
- Verifier mutation chase: round counts reached 5-6 for the capture tool and 4 for the router-name todo, each round finding a new untested-but-correct call site. The standard was relaxed (see decisions.md / the verifier rules file). Keep verifier briefs to the plan's own bar: one mutation per NEW rule, plus anything that leaks or is wrong.
- Rebase conflicts so far were append-only locale files and generated keys.rs (keep both blocks, run i18n-gen) and one test-infrastructure overlap (two different overrides for the fake's `show rc` answer: both kept).
- Model quota errors ("monthly quota exceeded") and gateway errors appear in bursts; a retry a bit later worked.

## [2026-11-27] First real capture: facts for the next todos (structure only, no values)
- Capture: KN-1811 on firmware 5.1.10, 94 manifest items (85 written, 9 skipped), 38 interface-stat items, 12 of 30 harness reads already decode, 18 fail as expected.
- Real shapes confirmed object-envelope again: hotspot, DHCP bindings, associations, IPv6 routes, policies, UPnP, media, usb, schedules, `show rc user`/`service`, `show mws associations`; `show ndns` booked is a string; `show components list` is an object; the log and ping use the continuation protocol (no /process/id).
- Surprise: `show ip nat` ALREADY decodes (a bare array whose rows fit NatSession) in the capture: todo 17 should still implement local paging and the real field names, but its red test needs a synthetic fixture with more than 200 rows, not the capture.
- The router refuses 8 reads with `Core::Configurator` router errors when asked as single `show rc` roots or as `show interface bands/rrd`: show-interface-bands, show-interface-rrd, show-rc-opkg, show-rc-dns, show-rc-vpn-server, show-rc-oc-server, show-rc-wireguard-server, show-rc-crypto; `show components pending` is not-found. The harness replay DROPS refused roots, so `live_vpn_servers` passes vacuously: todo 22 must replay a refused root as a router error (structured skip record) before it can claim the VPN read is proven.
- The anonymizer lessons: free-text comments in a running config span several words; firmware interface references (`interface: {id, name, ...}`) must not be learned as host names.
- A privacy tool that rewrites text must also prove it preserved the schema: a learned generic word that equals a firmware key corrupted keys inside the first real capture (found only by looking at key paths with a value-free shape view, `kcc-shape.py`). Todo 12 round 4 adds the vocabulary rule and a fidelity self-check. Lesson for the F-wave: verify fixtures against the capture's KEY PATHS, not only against decode results.

## [2026-11-28] Todo 16 gotchas
- kcc-web `/ui/admin/scheduled/new?...&kind=policy_switch` answers 503 when the page has no scheduler attached: build `Scheduled::over(Some(Stub::new()), builder)` (or `build(Some(..))`), never `None`, for dialog tests.
- `cargo test` stops at the first failing test binary of a crate: a gate run that fails in the middle leaves later binaries unrun; rerun the whole gate after the fix.
- A `show_fixture("ipv6/route", ...)` override can be the envelope or a bare list; the projection unwraps `route6` before appending the running static routes.

## 2026-11-28 Verifier lesson (todo 14 round 1)
- The fake-router projection of a real shape (plan procedure step 4 / IS-11) was changed by the worker but pinned by no test (mutant: projection back to the old shape survived every suite). Every decoder todo of wave W4 (13, 15, 16, 17) must have a test that reads the fake's DEFAULT answer raw for every model/firmware profile and asserts the captured envelope/keys. Verifiers of 13, 15, 16, 17: mutate the fake projection and require a named test red.

## [2026-11-28] Todo 16 fix round: clippy lessons
- Run `clippy --keep-going` so every crate reports in one pass: a lib error in one crate hides the test-target errors of the next.
- Strict lints hit in tests: `too_long_first_doc_paragraph` (keep the first doc paragraph to one sentence, put details in a second paragraph), struct destructuring with `{ .. }` (bind the field and compare it), `assert!(x.is_err())` (use `assert_eq!(x.ok(), None)`), `shadow_reuse`/`shadow_unrelated` (rename re-bound `answer`/`rows`/match-arm bindings), `ok_or(format!(..))` (use `ok_or_else`).

## [2026-11-28] Todo 13 round 2 (verifier B1/B2 fixes)
- Web DHCP tables write `id="host-{index}"` on each row header, so a `row.contains("host-N")` name check is vacuous. Assert the device cell itself: `real_shape.rs::device(row)` extracts the trimmed text of `<th scope="row" ...>...</th>`; use candidate names that name their source (`client-name-a`, `lease-name-b`, `lease-host-c`, `arp-name-d`).
- `SortKey::Missing` sorts last ascending AND first descending, the same place as `u64::MAX`; a sort test for the `infinity` lease needs a lease without `expires` listed first in the input to tell them apart (stable sort).
- Raw default pinning of the fake: `crates/kcc-testkit/tests/real_shape_defaults.rs` loops `Model::ALL` x `firmware_lines()`; `show_rc(json!({...}))?.configuration_tree()` is the `/show/rc` subtree (pointer `/ip/dhcp/host`). The default config has no static hosts, so the test parses `ip dhcp host ...` first.
- `lease::expires` now wraps `lenient::opt_number` after the `infinity` check (`D::Error::custom` of the value-free serde_json error).

## [2026-11-28] Todo 16 fix round 3 learnings
- `cargo test` takes one TESTNAME before `--`; several filters go after `--` (`cargo test -p x --test t -- a b c`).
- clippy nursery `too_long_first_doc_paragraph` fires on a 3-line first doc paragraph; `shadow_reuse` fires on `let operation = operation(router)?;` in tests too.
- In the policy write path the generic `verification::complete` spec (running-config text, `command_present` prefix match) runs inside `apply_cli` before the domain `show rc` read-back; its absence check matches by exact words, so a removal with another value passes it, which is why the domain read-back has to verify removals by the setting's key.

## 2026-11-29 Stack integration lesson (todos 21 + 19)
- Each todo is verified alone against its own base; a STACK can still break the build through a manifest or import that one todo removed and another adds: todo 21 moved `tokio-util` from kcc-domain `[dependencies]` to `[dev-dependencies]` (its `read_log` no longer used it) while todo 19's new `components/read.rs` uses `tokio_util::sync::CancellationToken` in production code. The stack gate (clippy step) caught it; fix = restore the dependency in the commit that needs it, then correct any commit message that states the move. Always gate the stack tip, never only the parts.

## 2026-11-29 Hardware QA lesson (todo 23 first run)
- An offline capture is only as faithful as its anonymizer: `anonymize/components.rs` turned a JSON number into a digit string and the fidelity check compared paths and kinds without noticing, so todo 19's strict decoder (written from the capture) rejected the real answer. Hardware caught it; no verifier could, because they all looked at the same stringified capture. Rule for later waves: decoders for numbers/booleans accept both kinds; the capture tool must preserve kinds and fail on a kind change.
- The setup note for the diag container: a master-key secret with another name needs `-e KCC_MASTER_KEY_FILE=/run/secrets/<name>` (README gap, for todo 26).

## [2026-11-29] Todo 26 (docs) notes
- `docs/METRICS.md` is generated (`cargo xtask gen-metric-docs`, compared by `crates/kcc-telemetry/tests/monitoring.rs`): a prose note can only enter through the catalogue description string in `crates/kcc-telemetry/src/metrics/catalogue.rs`.
- Todo 11 made the typed confirmation the router ID; USER_GUIDE/SECURITY still said "router name" in 8 places until todo 26.
- The 5.1 evidence cell of the FIRMWARE table still reads "live verification not yet run" (unchanged on purpose); the todo 25 sentences go into FIRMWARE.md "Confirmed on hardware" and CHANGELOG Fixed.

## [2026-11-30] Todo 24 follow-up: Port race (CI flake `a_mixed_save_tightens_an_open_session`, `Bind { AddrInUse }`)
- Cause: `free_port()` in `crates/kcc/src/server_listeners/tests/fixture.rs` bound `127.0.0.1:0`, read the port and dropped the listener; `Fixture::start` then spent hundreds of ms (state, API key, handler, Web UI) before the supervisor bound that main port, and any other `bind(0)` in the test process (another test's listener, a held listener, a kit listener) could get it from the kernel. `ServerError::Bind` comes only from the main bind in `Supervisor::start`, so the CI failure was the start, not the later restart. The CI port 39071 is odd and in the lower half of 32768-60999, which is where Linux puts `bind(0)` for SO_REUSEADDR sockets (connect() source ports prefer even ports), so the thief was most likely another listener, not a client source port.
- Repro: run the real tests in a private network namespace with a tiny ephemeral range: `RANGE="40000 40255" unshare -rn <script: ip link set lo up; echo $RANGE > /proc/sys/net/ipv4/ip_local_port_range; exec "$@"> <kcc lib test binary> server_listeners --test-threads 16`. Unfixed: 8-9 of 46 fail per run (main `Bind AddrInUse` at start; dedicated skipped at start; `/metrics` refused after a restart; the supervisor's own rebind of the port it just released (`ShuttingDown`); the shutdown tests' own re-bind of `old`). Needs no root and touches no host port: safe while other workers run tests.
- Fix (tests only): new `tests/ports.rs`. `free_port` hands out ports in turn from a band just below the kernel's ephemeral range (Linux: read `ip_local_port_range`; macOS/Windows: below 49152), probed free at pick time; neither `bind(0)` nor connect() source ports ever land there, and no two picks of a process coincide. That also covers the windows a typed retry cannot see (metrics bind failure is only logged by the kit; the supervisor rebinds a released port; a test re-binds a released port). On top, the repo's serve_port.rs idea: `Fixture::start` retries (5x, fresh ports) on `ServerError::Bind` with `io::ErrorKind::AddrInUse` or on a dedicated listener skipped on its fixture-picked port (`Setup.dedicated = true` replaces hand-written `[mcp.dedicated]` tails); `restart_on_free_port` re-plans a restart reverted with `RevertReason::Bind { Dedicated }` on its picked port. Ports a test binds/holds itself are never retried.
- Mutation proof: band removed (retries kept) -> netns stress red (metrics/rebind windows); retries removed (band kept) -> the 3 deterministic tests in ports.rs red.
- Unproven: another PROCESS binding an explicit port inside the band between the pick and the bind is only covered for main/dedicated (retry), not for the metrics port or the supervisor's rebind of a released port; when the ephemeral range starts at 1024 there is no band and picks fall back to `bind(0)` (retries only).
- [2026-11-30] Todo 26b: a BACKLOG "known gap" can go stale when a fix lands (the "DNS writes have no read-back" line); grep BACKLOG for the changed module's path before landing docs.

## [2026-11-30] Follow-up adv: RUSTSEC-2026-0620 (curve25519-dalek AVX-512 backend) turned cargo-audit and cargo-deny red on master
- Cause: a new advisory (published 2026-11-29) on curve25519-dalek `1.1.0..=5.0.0`; patched `>= 5.1.0` (crates.io 2026-11-29T06:38Z). The lock held 4.1.3 (ed25519-dalek 2.2.0 <- jsonwebtoken 11.1.0 `rust_crypto` <- rmcp-server-kit 3.21.1 `oauth`) and 5.0.0 (russh 0.65.4 and ed25519-dalek 3.0.0 / ssh-key -> kcc-ssh, kcc-testkit). Nothing of ours changed.
- 5.1.0 was inside the 3-day cooldown, so the fix took the core guideline's emergency path (RUST_GUIDELINES Section 10, CONTRIBUTING "Dependency cooldown"): `CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow cargo update -p curve25519-dalek@5.0.0 --precise 5.1.0`, a floor in `[workspace.dependencies]` (`curve25519-dalek = { version = "5.1.0", default-features = false }`) inherited by kcc-ssh under `[target.'cfg(false)'.dependencies]`, and the vet exemption moved 5.0.0 -> 5.1.0. Without the floor a plain `cargo update --dry-run` printed `Downgrading curve25519-dalek v5.1.0 -> v5.0.0`; with it, `cargo update` fails with "too new" until 2026-12-02T06:38Z (expected by the guideline). After that date the floor stays; nothing to undo.
- Gotcha: any `cargo update -p X` re-resolve on this lock re-points multi-major-range edges that have nothing to do with X (tempfile `getrandom >=0.3,<0.5`: 0.4.3 -> 0.3.4; windows-sys 0.61.2 -> 0.52.0 for errno/rustix/...). Revert such edge lines by hand and prove the lock with `cargo metadata --locked`. `cargo vet prune` likewise drops unrelated `imports.lock` entries: restore imports.lock and prove `cargo vet --locked`.
- Gotcha: cargo-deny takes `--config` BEFORE the subcommand (`cargo deny --config <file> check`); after `check` it is rejected (exit 2).
- Cargo 1.100 build-dir layout: build-script stdout is no longer at `target/debug/build/<pkg>-<hash>/output`; use `cargo check --message-format=json` and read the `build-script-executed` messages (`cfgs`).
- Still red after the upgrade: RUSTSEC-2026-0620 on curve25519-dalek 4.1.3 only (no 4.x fix). Its AVX-512 code is compiled only under `cfg(all(curve25519_dalek_backend = "simd", nightly))` and its build.rs emits `nightly` only for a nightly rustc; every kcc build compiles on stable 1.100.0 (proved: build-script cfgs `curve25519_dalek_bits="64"`, `curve25519_dalek_backend="simd"`, no `nightly`). The only real fix is rmcp-server-kit 3.22.0 (jsonwebtoken 12 -> ed25519-dalek 3 -> curve25519-dalek 5; also drops rsa 0.9 and crypto-bigint 0.5, the crates behind RUSTSEC-2023-0071/-2026-0387), but it is a minor release with wire-behaviour changes (RBAC for skills/resources, jsonwebtoken 12 rejects unknown `crit` headers, a new duration parser) and published 2026-11-27T20:19Z (cooldown until 2026-11-30T20:19Z): a separate, owner-reviewed bump. The time-boxed ignore text for both deny.toml and .cargo/audit.toml was proposed (tested from scratch copies: deny all ok, audit exit 0), not added: owner decision.
- 2026-11-30 mcp-size: every curated MCP read answers `{op, value}`, and `truncate.rs` `bulkiest_array` only sees top-level arrays. So an over-cap answer whose `value` is an object or string (NAT `sessions`, `interfaces list`, `system_log`) is cut to `{request_id, truncated}`, and a bare-array `value` keeps a prefix with no total and no cursor. Measured on a run 7 replay at 32 KiB: clients 47/246, components 14/105, NAT 0/200. Report: `.omo/evidence/mcp-result-sizes-kcc-live-readiness.md`.

## [2026-11-30] Todo 30 learnings
- `route.rs` gives every tool whose input schema has a `cursor` property `Some(parse(cursor).unwrap_or(0))` as the shaping cursor, so adding `cursor` to `ReadInput` makes every read's cut name `next_cursor`.
- A `{op, value:[...]}` result was already cut by `bulkiest_array` (`value` is a top-level array); only `value` objects (NAT `{offset,total,rows}`) and the missing counts were the defect.
- Mutations that delete a call often fail to compile because `unused` is denied workspace-wide (unused `mut`, unused imports): mutate the argument instead (e.g. `paginate(&mut items, None, limit)`, `.or_else(|_error| parse_cursor(None))`).
- `paged()` parses a list cursor a second time; a mutation of the `read()` cursor parse only goes red on a non-list op (NAT `sessions`).
- `docs/MCP_TOOLS.md` carries no input schemas; tool input changes need a preamble edit in `registry/docs.rs` if the reference should mention them.

## 2026-12-01 Todo 31 finish: lessons (value-free)
- The cargo slots, not the compiler, were the cost: batch every test target of every crate into ONE `cargo test -p a -p b --test x --test y --no-fail-fast` and run built test binaries directly (from the crate directory) for the "three times" proof; xtask gates after the first `cargo xtask` can run as the built binary from the repository root.
- clippy at the workspace's lint level rejects, in test code too: `assert!` in a test that returns `Result` (return `Err(...)` instead), scoped visibility on fields, `x.and_then(..)` as a closure's tail (write `let v = x?;`), `crate::a::b()` call paths (import the module), first doc paragraphs over one sentence, `else if` without `else`, and a `continue` that ends a loop body. `#[expect(clippy::missing_errors_doc, clippy::missing_panics_doc, clippy::panic_in_result_fn)]` on the test module is the house form.
- `kcc-domain/tests/profile_coverage.rs` lists the suites that replay one fixed router (`SINGLE_PROFILE`); a new suite that does not iterate `PROFILES` must be named there with a reason.
- The real-shape parity harness (`live_capture_decode`) compares every committed fixture path-for-path with the capture; a partial fixture of `rci-root` is allowed (`PARTIAL_ITEM`: only what the capture alone holds is ignored), any other fixture must hold every captured path of its item (add a row with the member, or list it as optional).
- A table page's rows are paged (50 per page, 200 for NAT sessions): follow the pager's "next" link before counting.
- Reads that keep a row but decode it to nothing (`ConfiguredRule.command`, `RouteTableEntry.command` on 5.1.10) pass a pure count check; the blank-row check and the Web page counts catch them.

## [2026-12-01] Todo 30 round 2 (30-r2): next_cursor only where following it advances
- `truncate.rs` `Bulk::start(cursor)`: for an array INSIDE `value` the start of `next_cursor` is the `offset` the answer itself reports (a NAT `sessions` page), never the call's `cursor`; the call's `cursor` counts only for an array that is the whole `value` (a paged list) or a top-level member of a tool with a `cursor` input. A cut of an unpaged object (`kcc_dns_read dns_proxy`) reports `truncated`, `bytes`, `total`, `kept` and no `next_cursor`. The next position uses `checked_add`, so a saturated start offers none.
- `oversized_row: true` (additive key) joins a cut that kept 0 of a non-empty array (the first row alone does not fit the cap); no `next_cursor` there (the walk ends; raise `max_result_bytes` or narrow with `fields`).
- Test-fake gotcha: the testkit's `show dns-proxy` is `overlay(fixture, projection)`; the projection replaces `proxy-status` with its own one-row answer, so a fixture list under `proxy-status` is lost. Put the bulky list under another key of the same object (`proxy-list`); `DnsProxyState.extra` carries it to `value`. A `replayed()` fake would keep `proxy-status` verbatim but needs every show read of the lab's login path as a fixture.
- Mutation driver pattern that worked (one mutation, exact-once match, `cargo test -p kcc-mcp --all-features --lib --test read_paging --no-fail-fast`, restore from a backup copy, `touch`, compare): 13 mutants, 13 RED.

## [2026-12-02] Todo 32 (DNS) round 2
- A whole-list removal over MCP (`kcc_dns_write` `fqdn_group` + `remove`, no `address`) now refuses `enabled`, `description` or `value` as `invalid_arguments`; the CLI cannot build that combination (its removal subcommand has no such options, `--include`/`--exclude` are one exclusive clap group, usage exit 2) and is pinned by a test.
- A viewer's refused removal POST is audited with outcome `forbidden` under the removal's own action id; a Web test that counts outcomes of an action must include it.
- `cargo xtask gen-tool-docs` renders operations, not field descriptions: a doc-comment change on a `kcc_dns_write` field leaves `docs/MCP_TOOLS.md` unchanged.
- The BACKLOG lists the DNS entry assumptions (record row shape, removal spellings, exclude row shape, list-name case, no refusal of an unknown interface or list) under "DNS records, domain lists and routes by domain list".

## [2026-12-02] Todo 33 learnings (value-free)
- A removal read-back by `Lacks` + a key every row must carry fails closed on the capture: the host route row has no `network`, `mask` or `gateway` (it has `host`), so a key of those members never "decodes apart". Keep the typed key compare (`words()` equality for NAT, named-member subset for routes) beside the generic running-configuration absence check.
- The fake's `command` rows for `ip route`, `ip static` and `show ip route` were the only reason the old decoders passed: change a decoder to the real shape and the fake projection has to change with it (new `projection/net_rows.rs`).
- The members check of the Web pages compares value TEXT, so a mask shown as a prefix length, an opaque `index` and a translated state word each need a listed reason; bools and values under 4 characters are not compared.
- Lints that bit a new module: `too_long_first_doc_paragraph` (first doc paragraph over about 200 characters, modules included), `or_fun_call`, `shadow_reuse` (rebinding `rows` after decoding), `absolute_paths` (name a serde trait through an import), `default_numeric_fallback` (a bare number inside `json!`).

## [2026-12-02] Todo 32 VPN round 2: lint lessons of this repo's strict clippy (value-free)
- `too_long_first_doc_paragraph` (nursery, 200 characters) applies to module docs and test docs: put a one-sentence summary first, then a blank doc line.
- `shadow_reuse`/`shadow_unrelated` are denied: a function that returns its input again (`Action`) needs a new name at the call (`opened`), also for closure parameters and `let-else` rebinding.
- `renamed_function_params`: trait impl parameters keep the trait's names (`f` for `fmt`); `missing_errors_doc` covers private functions returning `Result` (`check-private-items`); `indexing_slicing` and `arithmetic_side_effects` apply to tests (`get(..8)`, `zip` instead of `index + 3`); `absolute_paths` forbids `kcc_i18n::keys::X` inline.
- A serde `rename(serialize = "x", deserialize = "y")` plus a newtype with a fingerprint-only `Serialize` and `Debug` keeps one struct for the Web (needs the whole key in memory), MCP and CLI without any of them being able to print it.
- The two global build slots starve a queued `kcc-cargo` for 20+ minutes under load: one `flock` on the same slot lock files held around a whole chain (clippy, tests, mutants, gates, with cargo called directly) needs one wait instead of one per command.

## [2026-12-02] Todo 32 users, round 2 (worker 32u-r2)
- Lints that bit new test and testkit code here: `field_scoped_visibility_modifiers` (no `pub(crate)` fields: tuple or accessor), `struct_excessive_bools` (more than 3 bools in a struct: group them), `too_many_lines` (100), `or_fun_call` and `option_if_let_else` (use `map_or_else`), `redundant_guards`, `too_long_first_doc_paragraph`, and the shadow lints (a second `let fixture` in one scope is denied: name each).
- `ValidatedRequest.path` of a root batch item is empty: the leaf catalog paths are in `persisted_paths` and `ordinary_paths`; a raw line has `unvalidated == true` and the line itself as `path`.
- A test fake that must answer arbitrary `fail-safe` shapes: `FaultInjection::fail_safe_shape(FailSafeShape::Fixed(value))`; the legacy documented shape is `FailSafeShape::Active`.
- Slot contention (other workers hold both slots for 30 minutes at a time): `KCC_CARGO_BIN=<script> /home/andrico/kcc-cargo` makes the wrapper take one slot and exec the script, which then runs cargo several times inside it (mutations, gates) with one wait instead of one per command; a clippy retry loop that waits for a flag file keeps the slot while a finding is fixed.

## [2026-12-02] Stack round of todo 31
- The capture's anonymizer replaces every secret value (ns3 blobs, preshared keys, hashes, peer keys) with the marker `<redacted>`: a redaction that compares a line with its redacted form sees no change on it. The migrate dry run decides "secret-bearing" with a probe word in place of the marker.
- A whole-tree `show rc` on a real router lists only nodes the configuration has; the `Core::Configurator` "not found" status belongs to a request that names the missing root. The replay fake must not put refusal roots into a tree it answers to a request that does not name them, or every read-back of a one-setting write fails.
- `kcc-web` test builds take 3 to 4 minutes after any source change; the domain suites rebuild in 20 to 35 seconds. Run the mutation list as ONE detached harness (`lstack-mut.py` pattern: backup copy, mutate one rule, named test, restore from the copy, touch, compare).
- clippy (nursery, pedantic, restriction subset) rejects: a first doc paragraph of more than about two lines, `%` (use `rem_euclid`), `else if` without `else`, an assertion in a `Result` fn, a bare `crate::path::Type` in a signature, more than three bools in a struct.
