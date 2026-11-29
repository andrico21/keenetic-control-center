# kcc-live-readiness: issues (append-only; defects found outside a todo's scope, flakes, surprises)

## [2026-11-26] Todo 4 (outside scope, not fixed)
- `crates/kcc-testkit/src/capture.rs` `verify_serial` reads `show identification` through `RciClient::show`, which retries as `POST /rci/show/identification` after a GET 404/405; the hardware protocol lists only GET for show resources. Left unchanged because todo 4 must not change `--allow-serial` gating; a real router answers the GET, so the POST never happens there. Reproduce: a FakeRouter with `FaultInjection.show_requires_post` containing `show/identification`, then `verify_serial`; the request log shows the POST.
- `crates/kcc-testkit/src/capture.rs` (now about 800 code lines, 478 before) and `src/anonymize.rs` (about 980, 764 before) are far over the ~250-line file budget; todo 4 kept the plan's placement (`items()` and `CALL_SITES` in capture.rs) and moved its new logic into `capture/continued.rs` and `capture/self_check.rs`. A later split (render/write, fetch, item table) would be a refactor of its own.

## [2026-11-26] Todo 4 fix round: residuals not fixed (by brief)
- NextDNS profile ids (`sni`, `uri`, `profile` under `nextdns`) are not aliased.
- `object-group fqdn` group names and their addresses are not aliased.
- `Rendered::write` reuses an existing capture directory without clearing it (stale files of an earlier run stay; predates todo 4).
- `map_ipv6` records a link-local address as a learned identifier even when its mapping returns it unchanged (small interface id, e.g. `fe80::1`); the self-check would then exit 3 on such a router (fail-closed false positive; predates this round).
- A 4-5 character name glued to a word character in another case (`Vasya` vs `vasya_pc`) is neither rewritten nor found (by the whole-word rule for short values); the exact spelling is still rewritten.
- The global `name` alias still over-learns system words (`admin` from whoami), now case-insensitively for values of 6+ chars.
- `capture.rs` (~960 lines) and `anonymize.rs` (~1290) remain over the file-size budget; this round put new logic into `anonymize/fold.rs`, `anonymize/mac_forms.rs`, `anonymize/variant_tests.rs`, `capture/self_check.rs` and `tests/capture/leaks.rs`.

## [2026-11-26] Todo 4 fix round 3: accepted residuals
- Not rewritten nor detected (no real router form, or would need a crate/normalization pass): JSON-escaped (`\uXXXX`) values inside text, NFD vs NFC, fullwidth forms, zero-width/soft-hyphen insertions, values split across a line break, base64 of a name.
- A 4-5 character learned value glued to a word character in another case is neither rewritten nor found (whole-word rule for short values; avoids false exit 3).
- A learned `fqdn` with a trailing dot does not match text without the dot.
- Link-local IPv6 that keeps its interface id is kept and not learned; a hashed link-local alias stays in `fe80::/64`.
- An IPv6 address glued to a letter or digit (`ip2a02:...`) is no longer rewritten; if the same address is learned elsewhere the self-check exits 3 (fail closed), else it survives.
- The post-open `(dev, ino)` check in `append_identifiers` (TOCTOU) has no test (needs a race); the pre-open symlink checks are tested. A parent-directory symlink swapped between check and open is out of scope.
- File sizes: `capture.rs` ~1000 lines and `anonymize.rs` ~1260 remain over budget (this round moved runs, components and identifiers-out logic into submodules; `capture.rs` grew by the components match and the split `write`).

## [2026-11-26] Todo 2 (outside scope, not fixed)
- `cargo machete` from the repository root (a G1 command) exits 1 on the base commit too: it reports `rmcp-macros` and `tokio` unused in the tracked `spikes/lint-macros/Cargo.toml` (`lint-macros-spike`). `cargo machete crates xtask` is clean. Reproduce: `cargo machete` at the repo root.
- With a TRACE subscriber, `hyper_util` logs the router's socket address (`127.0.0.1:<port>` in tests) at DEBUG/TRACE under its own target; `kcc_rci=debug` does not enable it, a bare `debug` filter would.

## [2026-11-26] Todo 11 (follow-ups, not changed)
- Only `web-kit-confirm-destructive-text` now says "Type the router ID ({ $id })". These still say "Type the router name to confirm" while their `{ $router }` now shows the display name (the gate still wants the id; the wrong-name error `web-explorer-confirm-name-error` names the id): `web-explorer-confirm-destructive-text`, `web-config-rollback-text`, `web-config-delete-text`, `web-config-raw-text`, `web-migrate-rollback-text`, `web-presets-rollback-text`, `web-system-entware-ssh-confirm-{read,probe,local,change}`, `web-system-entware-ssh-intro`; the typed field's label `web-explorer-confirm-name` is "Router name". Reproduce: add a router named `Home Office`, open Configuration > Roll back.
- Fragments rendered with a bare `fragment_shell` show the id where they name a router through `Localize::router_name` / `Shell::router_name` (e.g. the preset compose panel's source line, the preset report downloads and the reveal dialog title); full pages and the pickers show the name.
- CLI Fluent messages with `$router` (cli.ftl, 64 uses) keep the id.

## [2026-11-26] Todo 4 fix round 4: residuals left as recorded
- R1: a learned value equal to an interface id (a client named `Bridge0`) makes the self-check fail (exit 3), because `show-interface-stat-<id>` is a router-derived manifest string. Fails closed; kcc's shapes keep ids under `id`/`interface`, not host keys.
- R2: the mode of an EXISTING identifiers file is not tightened to 0600 (only a new file is created 0600, as the plan requires).
- R4: a run killed between `Rendered::write` and the self-check leaves an unchecked capture directory; the next run refuses it (exit 1), so the operator must inspect or delete it.
- Out of scope, found while deciding the IPv4 sweep: the anonymizer rewrites any dotted-quad run, so 4-part version strings in JSON (the `show version` `title`, component versions) become `203.0.113.N` in the fixtures (fidelity loss, not a leak). Todo 12 may want to know before reading component versions from the capture.

## [2026-11-27] Todo 11 fix round: outside scope
- `web-admin-role-scope-help` / `web-admin-error-scope` say "router names" (en; de "Routernamen"; kk) while role scopes match router IDs. Pre-existing wording; candidate for todo 26 or a follow-up.

## [2026-11-27] Todo 4 fix round 5: residuals D16-D18 (verifier proposed fixes for possible later round)
- **D16** (low, ~7% of addresses): a learned IPv4 address written in reversed form (in-addr.arpa or reversed ISP PTR) survives when the reversed quad falls in a range kept by the anonymizer: loopback (ends in .127), multicast (.224–.239), link-local (x.x.254.169), or netmask-shaped.
  - Location: `crates/kcc-testkit/src/anonymize/ipv4_forms.rs:158–168` (the reader `holds_learned` only compares forward windows), and `anonymize.rs:907–913` (`keeps_ipv4` keeps those ranges).
  - Repro: learn `81.2.69.230`, then `text("<230.69.2.81>.in-addr.arpa")` unchanged, self-check passes (exit 0).
  - Proposed fix (verifier round-5 report):
<<'FIX_D16'
In `holds_learned`, after matching each window's forward bytes, also match its reversed octets against `learned`:
- After line 165, add `|| quad(run, &reversed_four).is_some_and(|address| learned.contains(&address))` where `reversed_four` = the window in reverse order.
- This fails closed: any learned address never survives reversed.
FIX_D16

- **D17** (low): a learned /48 in the `ip6.arpa` nibble form (12 dots, e.g., `1.2.3.4.5.6.0.0.0.0.0.a.b.c.d.ip6.arpa`) or dashed spelling (e.g., `2a02-6b8-1c2d`) survives with exit 0.
  - Location: `crates/kcc-testkit/src/capture/self_check.rs:114–127` (reader `learned_addresses` and `anonymize/runs.rs:225–235` (`holds_prefix` reads `:` spans only).
  - Repro: addr `2a02:6b8:1c2d:3e4f:...` with ptr `1.2.3.4.5.6.0.0.0.0.0.a.b.c.d.ip6.arpa` gives exit 0 with nibbles in file; dashed `-` spelling survives too.
  - Proposed fix:
<<'FIX_D17'
In `learned_addresses`, add each learned /48's nibble string (12 reversed nibbles joined by `.`) and its `-`-joined spelling (plain and zero-padded) to the needles checked by `holds_prefix`. Example: `2a02:6b8:1c2d::` -> nibbles `d.2.c.1.8.b.6.0.a.0.2.0` and dashed `2a02-6b8-1c2d`.
FIX_D17

- **D18** (low): `cafe:<G48>::1` (non-routable leading group joined to a routable /48) keeps `<site>` as the subnet and exits 0 even when `<G>` is learned.
  - Location: `crates/kcc-testkit/src/anonymize/runs.rs:134–153` (`shape` function), with `anonymize.rs:819–823` (a Routed address keeps its s3).
  - Repro: `text("cafe:<G48>::1")` with G learned -> exit 0, marker in file.
  - Proposed fix:
<<'FIX_D18'
When `!is_routable(s0, s1) && is_routable(s1, s2)` (non-routable leading group but routable offset-1 pair), classify as `Embedding` (subnet dropped) instead of `Routed`. Add test case `cafe:<G48>::1` and `1:<GC>` to `addresses_joined_to_link_local_or_multicast_groups_are_rewritten`, asserting that the `:site>` group is rewritten with the learned address.
FIX_D18

## [2026-11-27] Todo 12 (outside scope, not fixed)
- The fake router answers `POST /rci/components/list` with its component-state OBJECT, while kcc's `components::read_components` reads `GET show/components/list` and decodes a SEQUENCE; replaying a fake-router capture shows it (`live_components_list`: "show components list at $: found object, expected a sequence", and `live_entware_status` through it). Reproduce: capture the fake with `kcc-capture --allow-loopback`, then `KCC_LIVE_CAPTURE_DIR=<abs dir> cargo test -p kcc-domain --test live_capture_decode -- --ignored live_components_list`.
- `kcc-capture` installs `tracing_subscriber::fmt().init()` without honouring `RUST_LOG`, so it cannot print its own value-free request list (`kcc_rci::session::send` DEBUG lines); todo 12's action log had to be reconstructed from the documented request set.

## [2026-11-28] Todo 28 (outside scope, not fixed)
- `crates/kcc-domain/src/diagnostics.rs` `read_log` (todo 21): when the first POST `show log` answer has `continued: true` it calls `client.start(path, ..)`, which is a SECOND POST in a new session (restarts the stream) and then polls a stream that never stops continuing. Before todo 28 this failed at once with `Decode(MissingPointer("/process/id"))`; now it ends with `RciError::Timeout` after the handle's 300 s deadline. Reproduction: `KCC_LIVE_CAPTURE_DIR=<abs capture dir> cargo test -p kcc-domain --test live_capture_decode -- --ignored live_log` (fails after 300 s, "the router did not answer in time"). Todo 21 should read the one-shot form or consume the stream's first chunks itself, never `start()` after a POST.
- `live_components_list` (object vs sequence) and `live_components_pending` (router not-found) still fail on the capture: todo 19.

## [2026-11-28] Todo 16: `show rc ip policy` real shape vs kcc's read-back (out of scope, for todo 25/29)
- `crates/kcc-domain/src/policies/change/apply.rs` `policy_commands` and `crates/kcc-web/src/routing_page/policy_rows.rs` `words` expect command-word rows under `/ip/policy/<name>`; the captured 5.1.10 tree holds an object per policy (`description`, `permit[{interface,enabled,no}]`, `rate-limit[{interface,input{auto|rate},output{..}}]`; see fixture `crates/kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-ip-policy.json`). Policy write verification answers InvalidResponse on hardware; the policies page shows no configured permits. Not changed by todo 16 (Must NOT).

## 2026-11-28 Todo 16 worker finding (rc policy read-back), owner todo undecided
- Worker claim-task-16 section (h): `crates/kcc-domain/src/policies/change/apply.rs` (`policy_commands`) and `crates/kcc-web/src/routing_page/policy_rows.rs` (`words`) read `show rc ip policy` as command-word rows. The captured 5.1.10 tree holds one object per policy (`description`, `permit[{interface,enabled,no}]`, `rate-limit[...]`).
- Effect on hardware if confirmed: a policy write read-back returns InvalidResponse, and the policies page shows no permits from the configuration.
- Todo 16 text: "Must NOT change ... the configuration reads `show rc ip policy` beyond what the captured shape requires". Todo 29 does not list this read. The todo 16 verifier (bg_f474e233) is asked to confirm or refute and name the owning todo. If confirmed and not owned: add it to todo 25 (fix failing changes from evidence) or a follow-up worker after todo 16 lands.

## [2026-11-28] Todo 15: outside-scope finding (mesh acquire read-back on the real shape)
- `crates/kcc-domain/src/mesh.rs` `plan` (the `mws acquire` branch): the read-back is `VerificationSpec::collection(show mws member, "", {"id": <candidate>}, true)`, which matches RAW rows. The captured 5.1.10 member rows carry `cid`, not `id`, so on a real 5.1.10 router the acquire read-back cannot find the acquired member. The fake still appends acquired members as `{"id": <candidate>, "online": true}` (assumed), so the tests stay green. Not changed in todo 15: what `mws acquire` takes as candidate (cid, MAC or a candidate id) is not in the capture; a fix needs `show mws candidate`-style evidence (todo 25 or a follow-up). Reproduce: `FakeRouter::show_fixture("mws/member", <real-5.1.10 fixture>)` and acquire `00000000-0000-0000-0000-000000000001`: the collection check looks for `id` only.

## 2026-11-28 Todo 15 worker finding (mesh acquire read-back), owner todo undecided
- Worker claim-task-15 section (h): `crates/kcc-domain/src/mesh.rs` `plan` (`mws acquire` branch) checks the read-back as `collection(show mws member, {"id": <candidate>})` on RAW rows. Real 5.1.10 rows carry `cid`, not `id`, so the acquire read-back cannot match on a real router. What `mws acquire` takes as candidate is not in the capture. Candidate owner: todo 25 (fix failing changes from evidence) or a follow-up worker after todo 15 lands. Same class as the todo 16 `show rc ip policy` read-back finding.

## 2026-11-28 Todo 16 verifier round 1: needs-fix (bg_f474e233) -> fix worker bg_e2da2410
- B1 CONFIRMED and owned by todo 16 (not 25/29): `show rc ip policy` real shape is an object per policy; `policies/change/apply.rs::policy_commands` and `kcc-web/src/routing_page/policy_rows.rs::words` reject/ignore it, so every policy write is applied then reported failed. Todo 16's own capture items include show-rc-ip-policy and procedure step 4 requires read-backs on real shapes.
- B2: no test pins the fake's captured ipv6/policy projections (mutants M8a/M8b survive). Same class as todo 14 m7.
- Rule for all W4 decoder todos: a read-back that fails on the captured shape belongs to the todo that owns the resource. Todo 15's `mws acquire` read-back (cid vs id) is therefore a todo-15 item if its verifier confirms it.

## [2026-11-28] Todo 13 findings outside scope
- `crates/kcc-app/src/poller.rs:563` `count_clients` counts object members, so the dashboard shows 1 client for a real `{"host":[...]}` answer (the fake now answers that shape too; no test pins it). Owned by todo 29.
- `crates/kcc-domain/src/interfaces/management.rs:225` `observed_sources` decodes hotspot rows as a bare list, so the envelope yields no evidence. Owned by todo 29.
- The notepad's "Todo 13a lenient helpers" says `lenient` is private `pub(crate)`; the tree has `pub mod lenient` with `pub fn`s.

## 2026-11-28 Todo 17 verifier round 1: needs-fix (bg_c2dc37dc) -> fix worker
- Product correct. Blockers: M9c survives (no test with an exact multiple of 200 rows: Next link rule follows total); stale crates/kcc-web/DESIGN.md:1055,1078-1079 ("router pages of 200"). Recommended: CLI/MCP assertion on `total` (M11).

## 2026-11-28 Todo 15 verifier round 1: needs-fix (bg_371a03b6) -> fix worker
- B1 CONFIRMED and owned by todo 15 (the earlier "todo 25" idea refuted: 25 is DNS/VPN only, 29 lists its planners without mesh): `mws acquire` read-back = VerificationSpec::collection(show mws member, {"id": candidate}) on RAW rows (workflow_verify.rs); real 5.1.10 rows carry `cid` -> VerificationFailed after a real acquire. The fake still appends acquired members in the old shape ({id, online:true}), which is why tests were green.
- B2: no test pins the fake's `show mws associations` `{}` (M12b survives). Notes: N5 projection.rs at 253 code lines; N6 `cid`/`known-host` now fold into id/name in output (plan-mandated, record for F1); N7 whether 5.1.10 accepts a cid as the `mws member` argument is for todo 23/25 hardware QA.

## 2026-11-28 CI flake on 3d5ec6f5 (todo 14 push), pre-existing test race, not caused by todo 14
- `kcc server_listeners::tests::dedicated::a_mixed_save_tightens_an_open_session` failed once on ubuntu CI with `Bind { port: 39071, AddrInUse }` (1 of 164 in `-p kcc --lib`; macOS and Windows green; every other job green).
- Cause: `crates/kcc/src/server_listeners/tests/fixture.rs::free_port()` binds port 0 and drops the listener, so another parallel test (or process) can take the port before the supervisor binds it (TOCTOU). 14 call sites use it.
- Action: failed job re-run on the same run id (no new push). Follow-up for a later worker (before F1): make the dedicated-listener tests not depend on a dropped free port (hold the listener and pass it, or retry the bind in the fixture) with a test that proves the race is closed. Do not fix inside a decoder todo.

## 2026-11-28 Todo 13 verifier round 1: needs-fix (bg_3f28c03b) -> fix worker
- Product correct (18/18 domain mutants killed, privacy rule pinned). Blockers are tests: B1 the Web name-join assertions match the row id `host-N` (dhcp_table.rs:123 writes id="host-{index}") so W1-W4 survive; B2 fake default answers not pinned raw (T5 rxbytes, T8 rc dhcp host key, T9 seed infinity lease, T10 ARP name).
- Notes: N3 never-expiring sort untested; N4 fixture copies "region": "EU"; N5 module sizes (synthetic.rs 262, dhcp_rows.rs 263, clients.rs 254, lib.rs 297); N6 lease::expires duplicates lenient number parsing; N7 client write read-back now only reads /host (previous bare-list shape was the simulator's invention); N8 todo 29 owns count_clients/management/new-device alerts (fake dashboard count is now 1); N10 registration_name now uses the DHCP host name for unnamed clients (follows from plan: empty name takes hostname).
- Worker used a forbidden `pkill -f` that ended only its own gate script.

## 2026-11-28 Todo 17 worker finding (MCP truncation), follow-up for the F1 sweep
- `kcc_nat_read` op `sessions`: a full 200-row page answer is truncated by the MCP result shaping to `{request_id, truncated}` (`kcc-mcp` truncate.rs `bulkiest_array` looks only at top-level arrays; the rows sit under `value`; the call has no cursor). Pre-existing (the old 200-row page truncated the same way); the todo 17 MCP test reads offset 440 on purpose. Product choice (cursor or per-page size), not part of a decoder todo: decide at the owner checkpoint or in F1.

## 2026-11-28 Todo 16 verifier round 2: needs-fix (bg_d532f5b9) -> fix worker
- B1 presence/addition, B2 fake pins, N1, N2 closed. New: B3 `apply.rs::holds` lets an order-less permit row satisfy an ordered permit: on the real object shape (no `order` member, no order words in running-config) a re-order of an already-permitted interface is reported verified with no change on the router. B4 mutant 7a (any interface satisfies an ordered permit) survives. B5 removals verified by "no identical row": `no description`, rate-limit removal with another rate/auto, word-form unpermit with another order all report success while the setting remains; unknown spellings of assumed multipath/standalone/route members make their removals verify silently. Notes N6 (string booleans read as positive permit), N7 (one malformed entry hides the whole table: loud, record in commit body), N8 (fake never emits `no:true` rows).
- Stack state: live-17 and live-13 sit on live-16's commit 7bb444ac (both gated PASS before this fix). After the fix: amend live-16, rebase 17 and 13 onto it, one more gate on the new tip, then verifier r3 on the todo 16 delta only.
- Todo 15 landed (080cdf4b); CI run 46144629654 queued on GitHub for ~2 h (Container green): do not push anything until it finishes.

## 2026-11-28 Todo 16 round 3 closed on worker proof; open hardware QA items (todos 23/25)
- Policy read-back now never reports a success the router did not make. Ordered permit (`permit global <if> order <n>`) fails loudly with VerificationFailed on /ip/policy/<name>/permit/order on a real 5.1.10 router (the object form has no `order` member, the running config keeps no order words; 0- vs 1-based order is unproven). Hardware QA must settle the order semantics and whether an `order` member ever appears; until then ordered permits on real hardware report failure after the write (honest, loud).
- Planner sends a rate-limit removal with its value (`no ip policy <P> rate-limit <if> input auto`) while the 5.1 catalog `no` form has no value: if the router refuses/ignores it, the read-back now fails loudly: check in hardware QA.
- Assumed (not in capture) object spellings: permit `order` member, `multipath`, `standalone`, `route` rows. Unknown policy members make the whole policies table unreadable (loud, by design).

## [2026-11-28] Todo 22 findings outside scope (not fixed)
- VPN server write read-backs (`crates/kcc-domain/src/vpn_servers/verification.rs` + `render.rs`): `sstp-server interface` is verified as `{"interface": X}` and `pool-range` with a numeric `size`, while 5.1.10 reports `interface` as a string and `pool-range.size` as text, so an SSTP interface or pool change that the router applies is reported as a failed verification on hardware. The fake keeps the assumed spellings for those two leaves (BEHAVIOUR.md says so). Owner: todo 25 (writes).
- `kcc-app/src/workflow_verify.rs::fetch` reads a `show rc` chain; when a change removes a top-level node entirely (for example the last `wireguard-server interface`), 5.1.10 answers the not-found status and the read-back fails with `RciError::Rci` instead of verifying the removal. No current test removes a whole node. Owner: todo 25.
- `kcc_domain::entware::read_settings` asks `show rc opkg {}`; a router without `opkg` settings answers not-found (the capture refused `show-rc-opkg`), so the Entware read fails there. With todo 22's replay of refused single-root items, the harness read that uses it now runs that failure instead of passing vacuously. Owner: todo 19.
- `kcc_domain::firewall::read` asks `show rc access-list {}` as a whole node; a router without any access list probably answers not-found too (unverified: the capture has the node). Candidate for the same `rc_nodes` treatment.

## [2026-11-28] Todo 20 findings outside scope
- Schedule action writes: `schedules::plan_action` sends `dow` as one integer (kcc's day-of-week bit field, catalog type Integer) while the 5.1.10 `show rc schedule` and running config keep `dow` as a comma list of day digits (value-free class `9,9`/`9,9,9,9,9`). The todo 20 read-back compares the decimal text exactly, so a router that rewrites the value fails loudly after the write. The planner's day encoding is for the write todos (25) / hardware QA (23): check what `schedule X action start 30 7 <n>` stores on a test router.
- `show ndns` on 5.1.10 has no `status`; the Web KeenDNS state row reads Not reported (no new string added). `show schedule` has no description/state; the schedules table shows Not reported in both cells.
- Assumed, not captured: a disabled service is absent from `show rc service` (the capture has 13 services, all `true`, and no `no service` line); an account without tags keeps `tag: []`. Both read-backs fail loudly if hardware differs.

## [2026-11-28] Todo 21 (outside scope, not fixed)
- `crates/kcc-telemetry/src/logs/parser.rs` `parse_record`/`timestamp`: a record needs an RFC 3339 `time` member or a `[Mon DD HH:MM:SS] ` prefix in `message.message`; the captured 5.1.10 record carries a `timestamp` string member (format not visible through the value-free shape helper) and an `ident` member, and kcc ignores both. Every reader that keeps parsed records may therefore see the captured records as malformed (`None` entries): the telemetry collector (`logs/service.rs`, stream mode) and the Web page's collector source (`kcc-web` `system_pages/log_collector.rs`), the Entware setup watcher's install classification (`kcc-domain` `entware/setup/watch.rs` `classify`: baseline by id still works) and `entware/service_log.rs` (filters by `process` parsed from a `name[pid]:` message prefix; the captured shape names the process in `ident`). Reproduction: `parse_records_now("r", &fixture)` over `crates/kcc-testkit/fixtures/KN-1811/real-5.1.10/show-log.json` gives three `(id, None)` entries. Fix needs the real `timestamp` spelling (a value-free format classification of the capture, or the hardware tour of todo 23) and an `ident` fallback for `process`; todo 21 must not change the watcher's parsing, so the Web shared-poller page builds its lines from the raw record fields instead.

## 2026-11-28 Orchestrator process lessons
- `pgrep -f <pattern>` run from the bash tool matches the tool's own shell (its command line contains the pattern); a `kill -- -PGID` then killed my shell. Never kill by pattern from the tool; list pids with `ps -eo pid,pgid,args | grep ... | grep -v grep` first.
- When amending a lower commit of a stack whose branches were cut from different bases, rebase the WHOLE stack onto master (`git rebase --onto master <old base> <tip>`) and compare `git rev-parse HEAD^{tree}` before and after: the replayed `.omo` chore commit is dropped as "already upstream" and the tree stays identical, so a gate run on the old history stays valid.
- Wave 5 claims 18/20/21/22 worker-reported out-of-scope notes: todo 20 schedule `dow` sent as one integer vs the router's comma list of digits (read-back compares text exactly: loud failure on hardware; owner: 25/23); todo 18 Web USB "Device" cell empty on real devices (router reports no vendor/product; `subsystem` could be shown: follow-up); todo 22 `show-rc-opkg` is now replayed as an error status (live_entware_status already failed earlier for todo 19).

## [2026-11-29] Todo 19 findings outside scope (not fixed)
- `crates/kcc-migrate/src/inventory.rs:224` reads `components list` through `optional_show` (GET, then POST `{}`), so it gets the first continued answer `{"continued":true}` and `available_components` is empty on 5.1.10 (and on the fake since todo 28). Reproduce: inventory against `FakeRouter` KN-1811 5.1 and inspect `available_components`. Fix: use `kcc_domain::components::read_components` or the background handle.
- `crates/kcc/tests/live_entware/probe.rs:32` (owner-run live probe) records `show components list`, which 5.1.10 answers not-found; the probe records an error instead of the list.
- MCP `kcc_system_read` components `list` on a real router returns about 100 components with 13-language `description`/`details` in each row's extra fields: likely above the MCP result cap and truncated to `{request_id, truncated}` (same class as the todo 17 NAT note). Unverified; hardware QA (todo 23).
- `queued` semantics are not in the capture: the Web components page shows a component staged for installation as Available when `components preview` does not list it (its staged-shape is assumed). Hardware QA (todo 23) should stage one component on a test router and record `components preview` and the list's `queued`.

## [2026-11-29] Todo 29 (outside scope, not fixed)
- MCP `kcc_clients_write` answered `{"error":"internal"}` when `read_client` failed with `UnreadableAnswer` (seen with the hotspot envelope decoder reverted, todo-29 RED run 2); decisions.md (todo 3) says MCP maps it via `WorkflowError::from` to `UnexpectedBody`. Reproduce: a fake whose `show ip hotspot` cannot decode, then `kcc_clients_write` op `access`.

## 2026-11-29 GitHub Actions queue delay
- CI for e57d4820 (pushed 23:38Z) is still queued 6.5 h later (7/26 jobs done). The 080cdf4b run took ~2 h in the queue. The ci-watch.sh loop gives up after 360 polls (3 h): restart it with ci-watch-start.sh when it expires. Do not push on top of a queued run (a newer push cancels it and hides a red job); the stack 18+16f+20+22 (tip eec51fe0) is ready and gated.
- Todo 29 note for the owner checkpoint (todo 24): management detection now treats real-shaped hotspot rows as evidence; a bridge with hotspot rows that do not include kcc's address reads NotManagement (the plan's own rule, same as ARP evidence today). The less protective direction: if kcc reaches the router through a bridge without appearing in its hotspot table, a change that can cut kcc off would run without the management fail-safe timer. Verifier bg_668d4e15 is asked to quantify it.

## [2026-11-29] Todo 23 hardware QA on kcc-diag (KN-1811 5.1.10): defects (value-free)
- D23-1 System > Components (`/ui/r/<id>/system/components`) shows the `web-kit-unreadable` message (1 error notice, no table). Log: WARN `kcc_domain::decode` `resource=components preview path=$.preview.size problem=mismatch` and WARN `kcc_web::system_pages::components` `found number, expected a string`. The router answers kcc's `POST /rci/components/preview {}` with `size` as a JSON number when nothing is staged; `size_only` in `crates/kcc-domain/src/components/read.rs` (around lines 157-171) accepts only a string. Why the harness missed it: the capture item `components-preview` holds `$[].preview.size` as a digit STRING in run 5 and run 6 although the request body is the same `{}`, so the capture anonymization (`crates/kcc-testkit/src/anonymize/components.rs` -> `Anonymizer::value`) turns the number into a string and the fidelity check (exit 4) does not flag the number-to-string kind change. Reproduce: open the Components page of a 5.1.10 router with nothing staged. Both halves need a fix (decoder accepts number or string; capture keeps the kind or the fidelity check fails on it).
- D23-2 Every telemetry round logs WARN `kcc_rci::session::journal: router request failed ... method=GET path=/rci/show/interface/bands cause=router_error ident="Mobile::Interface" code="6553609"` (first one, then deduplicated with `suppressed=N`; 2 lines in a 2-minute page tour). Caller: `crates/kcc-app/src/poller.rs` around line 459 reads `show interface bands` unconditionally (`unwrap_or(Value::Null)`), while capability detection already logs the same refusal as DEBUG `optional router resource absent`. Fails the "zero WARN from kcc_rci during the tour" check. Reproduce: run `kcc serve` with any KN-1811 5.1.10 profile and watch the log for one poll round.
- D23-3 Harness `live_real_shape_fixtures_match_the_capture` fails on a FRESH capture (run 6) while every one of the 30 reads passes: transient optional fields differ between captures. Only in run 6: `show-associations $.station[].roam (string)`, `show-ip-hotspot $.host[].roam (string)`. Only in the fixtures (present in run 5, absent in run 6): `show-log $.log.*.message.repeated (number)`, `show-mws-member $[].fw-checking (bool)`. The exact path-set rule cannot hold across captures for per-row/per-moment fields; decide between union fixtures plus an optional-path allowance and a looser parity rule.
- Observation (cosmetic, not a failure class): VPN servers, SSTP card, "Client addresses" shows an address and a number side by side without a label or separator.
- Setup note: a container whose master-key secret has another name needs `-e KCC_MASTER_KEY_FILE=/run/secrets/<name>` (the image sets `/run/secrets/kcc-master-key`); without it `admin init` fails with `state I/O on /run/secrets/.master.key.1.tmp: Read-only file system`, i.e. kcc tries to create a master key inside the secrets mount. deploy/podman/README.md does not mention renaming it.
- Known items re-checked: schedules page reads (1 row); VPN pages read (crypto map etc. no failure); components preview answers POST (HTTP 200, the decode fails per D23-1); ordered permit and the Entware installer log ident were not exercised (writes are out of scope).
