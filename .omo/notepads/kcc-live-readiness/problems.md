# kcc-live-readiness: problems (append-only; unresolved blockers)

## [2026-11-26] Todo 5: acceptance gap (fake-router request log)
- The CLI acceptance "nothing sent to the fake router (its request log is empty)" is not covered by a test. The unit tests drive `typed` through the injectable prompt (mismatch gives exit 2 with `cli-secret-mismatch` and returns no secret). Every caller reads the new secret with `?` before it builds or sends the change. But all six router callers call `new_secret` after `Session::open`, which signs in and reads the router. So after a mismatch the fake's log would hold the sign-in and read requests, though never the change. An empty log needs either the prompt moved before `Session::open` in each caller (then a permission or protected-account refusal would come after the user has typed twice) or a prompt seam on `Ctx` (a production seam only tests need). Not done; owner or orchestrator to decide.
- `crates/kcc-web/src/auth.rs` was already about 573 pure LOC before todo 5, over the 250 limit; todo 5 adds 7 lines.

## [2026-11-27] Todo 12: real capture blocked by the capture self-check (exit 3)
- `kcc-capture` against the owner's router (read-only, protocol followed) exited 3: "self-check found a host identifier in manifest.json; the capture was deleted". No capture directory, no identifiers.txt. The protocol forbids a retry with a weaker tool, so the harness red run against real shapes is not done. Most likely the recorded residual R1: a learned host value equal to an interface id inside a `show-interface-stat-<id>` manifest item name (the manifest scan covers those names on purpose). Needs an orchestrator/owner decision: e.g. name interface-stat items by index (`show-interface-stat-<n>`) or alias the interface id in the item name, then re-run todo 12's capture. Blocks the real-shape work of todos 13-22 and 28.

## [2026-11-27] Todo 12 round 2: capture still blocked (exit 3), now diagnosed
- The round-1 blocker line above is superseded. With value-free diagnostics, run 2 exited 3 on two causes:
  - (1) a firmware interface id in a `show-interface-stat-*` manifest item name. Fixed by the C1 manifest exemption, with tests, but not yet proven on the router.
  - (2) three learned route comments (`rci-root.ip.route[n].comment`) left in running-config.txt by the config anonymizer. This is a data-file finding, so it is not fixed by rule.
- Proposed: make `Anonymizer::config` also replace learned values across each printed line (multi-word values). After that, one capture run remains.
- Fidelity concern (not a leak): the interface id of (1) was learned as a host name from a hotspot host's `interface` object. The anonymizer therefore rewrites that id to `host-N` in every data file, which breaks replay of interface-keyed answers. A narrow learning rule may be wanted, but the key is masked in the diagnostics, so it is not classified with certainty.

## [2026-11-27] Todo 12 round 3
- RESOLVED: kcc-capture exit 3 on the owner's router. Run 3 exited 0 after the config whole-text replacement and the interface-reference learning rule; the capture is in `.omo/evidence/live/KN-1811-5.1.10/`.
- OPEN: the harness replay leaves rc roots the router refused out of its answer, so `live_vpn_servers` passes vacuously (4 of 6 roots refused with `Core::Configurator`). Option: replay a refused rc root as the same router error (the manifest only keeps a Debug string today, so a structured skip record would be needed). Decide in todo 24 or the orchestrator.
- OPEN: `live_nat_sessions` decodes the real capture, against the plan's expectation, so todo 17 may have less to fix than planned.

## [2026-11-27] Todo 12 round 4
- RESOLVED: the run-3 capture's key paths were not the router's (learned generic words rewritten inside firmware keys and config keywords). Run 4 was taken with the vocabulary rule, the substring guard and the new fidelity check (exit 4); embedded alias keys 651 -> 0. Todos 13-22 and 28 should copy key paths from the run-4 capture only; `defective-run3-KN-1811-5.1.10/` is kept locally for comparison and must not be used for fixtures.
- OPEN (unchanged): the harness replay leaves refused rc roots out, so `live_vpn_servers` passes vacuously; `live_nat_sessions` decodes the real capture.
- OPEN (residual of the rule): a router value equal to a vocabulary word is now kept verbatim in the capture (by design). A schema key counts from 3 objects; an owner-chosen name used as a key in 3 or more non-name-keyed objects would count as a firmware word. Name-keyed maps (users, schedules) are excluded structurally; no other such map was seen in run 4.
- Precision for the line above: what was verified in run 4 is that the 3 words dropped from identifiers.txt each entered the vocabulary through a legitimate source (one a key in 561 objects and a config command word, one a key in 5 objects, one a request word), and that no remaining identifier equals a key found in 3+ objects of the written capture. No full audit of every name-keyed map of the firmware was done.

## [2026-11-28] Todo 12 round 5
- Resolved: D1 (an owner name counted as vocabulary through name-keyed maps), D2 (untested secret/serial/text-rule guards), D3 (fidelity masked every non-vocabulary key; counts missing). The run-4 capture is set aside (`defective-run4-KN-1811-5.1.10/`); the current capture is run 5.
- Residual, by design: a learned name that sits as the key of a map kcc does not know as name-keyed is NOT rewritten any more; the self-check refuses such a run (exit 3) instead. On the owner's router no such key exists today (run 5 exit 0). A new name-keyed map found that way is added to `names_below`.
- Residual: kcc-capture's tracing has no per-request filter (tracing-subscriber without env-filter), so the kcc-capture lines of agent-actions.log are reconstructed from the tool's fixed request set (request code unchanged since run 2); the serial-script lines are logged live.

## 2026-12 Not ticked on purpose
Todo 44 (wave B): B1-B6 landed; B7 sub-items (KeenDNS transfer code/access table, dashboard cards, Components update channels) are not audited against the code: audit them before ticking. Todo 46 (wave D): D1 ntce, D3 nvox and D2 cifs/dlna/torrent/udpxy/WebDAV landed; the HTTP proxy write is NOT delivered (no catalog write wired). Todo 45 ticked: C1-C8 landed.

## 2026-12-19 Blocked on an owner decision: how builds run
Todos 44 (B7 dashboard cards, HTTP proxy) and 46 (HTTP proxy) have their units committed on branches (wave-dcard, wave-proxy) but cannot be gated or landed: the owner forbade debug targets and C: space talk, and has not said how builds should run (A release-only small target / B CI as the gate with PRs / C capped debug). Also blocked behind it: wave-tls, wave-rmig, wave-sysvol, wave-cat (verification and fix rounds need cargo), todos 36, 43, 49, capture run 11 (needs the 5.2 path list from wave-cat), the 5.2 units. Marked [~].

## 2026-12-20 PAUSED by the owner
State: master b2233be4 (CI green after a macOS rerun). Branches: ci/macflake 27875a0f (deterministic ndw4 stops-answering test), wave-w52a aab366ec (lockout policies + backup, UNVERIFIED), wave-w52b a0bac0df (keyword filter, UNVERIFIED), wave-w52c 00296414 (VRRP tracking + FQDN routes; R44 verdict needs-fix: see verify-task-r44). Open: R44 fix round, verifiers for w52a/w52b, then one ci/ stack with macflake, remaining 5.2 units (pppoe host-uniq, import by URL, dsl stats, security page, call filter/phonebook, WG server port/routing, on-demand), ndw4 diagnosis against the router, todos 36/43/49/50, F1-F4. Rules: builds only via kcc-cargo (30 GiB cap, crate by crate, kcc-target-rm after), CI via ci/<name> branches + gh workflow run, no waiting with sleep: completion notifications arrive on their own.

## 2026-12-22 PAUSED by the owner (second pause)
State: master b2233be4 (green). ci/w52 on origin (6b274631 = macflake + W52A + W52B + W52C + stack fix): CI run 51025045432: Ubuntu OK (43 min), Windows OK (59 min), macOS CANCELLED twice at ~15 min (first attempt and the --failed re-run), no reason in the log (the re-run log is gone: 404). Earlier ci/cat macOS ran fine (~57 min) so this is not a plain timeout: investigate (cancel on runner, concurrency group cancelling? check the workflow `concurrency` and whether a newer run of the same ref cancelled it: I started a re-run while the same ref had another dispatched run).
Branches (all committed): wave-w52d 04782a06 (host-uniq + import by URL + R47 fix), wave-w52e c81f6af1 (xDSL + WG server + R48 fix), wave-w52f 80b5df7b (call filter/phonebook + R49 fix): fix rounds NOT re-verified; ci/macflake 27875a0f is already inside ci/w52; wave-w52a/b/c inside ci/w52.
Open: macOS cancel cause, land ci/w52, re-verify w52d/e/f fix rounds, stack them (second CI branch), remaining 5.2 units (security page, on-demand type), ndw4 vs the real router (ndw2 works), todos 36/43/49/50, F1-F4. Owner decision pending: W52D import-URL private ranges refused by default (LAN imports blocked) - make it a setting? 

## 2026-12-27 Real-router finding (owner checklist)
KeeneticOS 5.2.2: POST {"show":{"rc":{}}} answers {"show":{"rc":{}}} (empty). Subtree reads ({"show":{"rc":{"user":{}}}}) answer. Fake router returned the whole tree, so every test passed. 16 verification sites in 12 kcc-domain files use path ["show","rc"].

## 2026-12-28 todo 57 verifier notes (not blocking)
Test gaps (survivors): empty-file guard, cache key per login, ChangeSet drop forgets, overtaken comparison, cache expiry, save waits, config page forces compare, Entware preflight on unknown. Two identical non-configuration 200 bodies compare as saved (needs a misbehaving proxy). Save-never-settles costs ~242 requests in 30 s. Real router: whether the two files hold identical command lines is unverified (asked the owner).
