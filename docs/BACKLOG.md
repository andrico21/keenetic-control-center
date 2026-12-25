# Backlog

Open items that do not block a release. One line each: where it is (`file:line`) and why
it stays open. Line numbers are those of the tree at the time of writing.

## Not proven on hardware

No owner-run `live_*` suite has run against a real router yet: every one logs `live-skip` and
returns, and the 5.1 row of the table in `docs/FIRMWARE.md` still says "live verification not
yet run" (the firmware doc test accepts that text). What a read-only tour of a real KN-1811
on 5.1.10 did confirm is in [FIRMWARE.md](FIRMWARE.md#confirmed-on-hardware): the read
pages, from a read-only capture of that router. Writes were not exercised by it; the one
write tried on that router was a DNS-over-HTTPS add. Until a test router is available, the behaviors below, and every other model and line, rest on
the manuals and the fake router only.

### Still open after the hardware tour (KN-1811, 5.1.10)

- Ordered permits: the policy read-back (`crates/kcc-domain/src/policies/change/apply.rs`)
  sees the router's object form, which has no `order` member, and the running configuration
  keeps no `order` words, so `ip policy <name> permit global <interface> order <n>` is reported
  as `VerificationFailed` on `/ip/policy/<name>/permit/order` (loud, never a false success).
  Whether the order is 0- or 1-based or only the row position, and whether an `order` member
  ever appears, is unknown. Check on a test router with `n` = 0, 1 and past the last permit.
- Policy objects: the `permit auto`, `multipath`, `standalone`, `ipv6` and `route` spellings are
  assumed (the capture holds permits and rate limits only), and an unknown member makes the
  whole policy unreadable on purpose. The planner sends a rate-limit removal with its value
  (`no ip policy <name> rate-limit <interface> input auto`) while the catalog's `no` form has none;
  if a router refuses it, the read-back fails loudly. Not checked.
- Schedules: kcc sends the days as the comma list the CLI manual shows and a 5.1.10 router
  stores (`0` is Sunday, `*` daily), and reads the change back by the exact text. Neither
  adding nor removing an action has been run on a real router; one that rewrites the list
  (another order, or `*` expanded) makes the change fail loudly after the write.
- Removals not yet run on a real router: `no ip dhcp host <mac>`, `no ip dhcp pool <name>`,
  `no schedule <name>`, `no schedule <name> action ...`,
  `no interface <name> wireguard peer <key>` and `no ip static ...` for the forms to an
  interface and from an address and mask. Each is verified by the running configuration; the
  peer's and the lease's removals also read `show rc` rows back, which a router that answers
  "not found" for an emptied node (the last lease, the last peer) would fail loudly. Open
  questions: removing a pool that serves static leases, and a schedule a client still names,
  are refused; whether the router would accept either is not known.
- Removals still missing (the guard lists each as `DEFERRED` in
  `crates/kcc-domain/tests/whole_config/item_ops.txt`): the IKE policy, IKE proposal, IPsec
  profile, IPsec transform set and crypto map objects (no router kcc has seen holds them). A
  firewall rule kcc cannot place has no Remove either. The guard does not enumerate the Web
  routes, so a Web add that is not in the item table is not caught.
- Removals not yet run on a real router: `no dns-proxy filter profile <name>` (the shape of
  `filter.profile` in `show rc dns-proxy` is assumed: the capture holds no profile), `no mws
  member <id>` (the manual says the member is left pending a factory reset; whether `show mws
  member` still lists it for a while is unknown, and kcc then reports the removal failed; a
  member list in an enveloped answer fails the read-back too), and the removal of one allowed
  address from the command line or MCP.
- Port-forward removal: kcc sends `no ip static <the row's words>`, and whether NDMS removes only
  that row or every row it begins is not known (no `no ip static` has run on hardware; the
  simulator removes by prefix). A removal is refused before it is sent when another listed
  forward's words extend the target's, and read back afterwards; when the router nevertheless
  removed a forward it did not name, the removal is reported failed (`VerificationFailed`) and
  that forward stays gone. A forward another client adds between kcc's read and its send is
  not covered: an unseen row cannot be compared, so a router that removes by prefix takes it
  and the removal is reported done. Follow-up: restore it the way the static-route removal restores
  the routes a broad clear took (`crates/kcc-domain/src/routing/change/restore.rs` rebuilds
  typed routes from the configuration text; the forwards have no such rebuild from a
  `ConfiguredRule` yet).
- DNS server rows: kcc reads and verifies DNS servers as rows of `show rc dns-proxy` and
  `show rc ip name-server`. A DNS-over-HTTPS row's member names `url` and `format` were seen
  once, not in a retained capture, and its `hash` and `domain` members are assumed. A
  DNS-over-TLS row's `hash` and `domain` members are assumed (`address`, `port`, `fqdn` and
  `interface` are captured). A plain server row without a domain or interface (`{address}`)
  is assumed. That `no ip name-server <address>` removes only the one plain row (exact-row
  removal) is assumed. The read-backs of server additions and removals have not yet been
  seen on hardware.
- DNS records, domain lists and routes by domain list (removals, the route add and the Domain lists tab): the lists are read as the router's `object-group.fqdn` map keyed by list name (captured on 5.1.10, with `description` and `include[{address}]`; the one captured route has `group`, `interface`, `gateway`, `auto` and `reject`). The static record row shape `ip.host[] {domain, address}` was confirmed by a capture of a real KN-1811 on 5.1.10 that holds a record. Not confirmed on hardware: the removal spellings `no dns-proxy route object-group <list> <interface>`, `no object-group fqdn <list> include|exclude <domain>`, `no ip host <domain> <address>` and `no object-group fqdn <list>` are modelled by the simulator, not seen on a router; the `exclude` row shape is assumed (no captured list has one); whether the router treats list names as case-insensitive is unknown (kcc compares them exactly, so `List-1` is accepted beside `list-1`); and a route to an interface or a domain list the router does not have is not refused by kcc, so the router's own answer is the only guard. A wrong guess fails loudly (an unread region on the tab, a removal refused, or a failed read-back), never as a false success.
- Firewall rule positions: kcc counts rules from 0, as the CLI manual (3.3.4) shows for
  `rule <index> ...`; the router's own `index` member in `show rc access-list` is a text id
  kcc does not use. The `deny` spelling of the property lines (`deny disable`) and the
  place of a schedule property are unchecked.
- `crypto` under an absent node: the VPN servers read asks for `crypto` with `map` as one path
  and treats a not-found status as "not configured"; what a router without `crypto` answers
  to exactly that request is not checked (the fake answers a path below an absent node with
  `{}`, like the captured IPv6 access-list answer).
- IPv6 firewall and pinholes (unverified on hardware): the stored words of an `ipv6 access-list`
  rule (`host <address>` or a bare address, `<address>/<length>`, `port eq`/`port range`), the
  accepted `no` form of a rule and of `interface ... ipv6 access-group`, whether a binding in a
  direction replaces another list there, whether `no ipv6 static ...` takes every row that begins
  with the same words, and the stored form of an `ipv6 static rule <n>` property are assumed: the
  capture holds empty answers for all three families. The read-back compares the running
  configuration's words, so a router that stores a rule in another spelling is reported as not
  verified, not as applied.
- `components preview`: kcc asks with `POST {}` (the only form tried), not `GET`; the staged
  shape (`install` and `remove` lists), the meaning of `queued` in the list, and a component
  staged for installation are assumed (nothing was staged on the tour).
- The Entware installer's real log `ident`: kcc recognizes its lines by the
  `Opkg::Manager: ` message prefix, the fake writes `ndm`; the real value was not seen.
- `mws acquire`: the read-back accepts a member whose `cid` is the candidate (or whose `id` is);
  that the router uses the candidate as the `cid`, and that it accepts a `cid` as the argument,
  is unchecked.
- Static routes and port forwards: the 5.1.10 rows of `show rc ip route`, `show rc ip static` and
  `show rc ip nat` are captured (named members; `crates/kcc-domain/src/nat/rule_decode.rs`,
  `crates/kcc-domain/src/routing/configured.rs`). Assumed, not captured: the `end-port` member of a
  port range, `to-address` for an IP target, the `show rc ipv6 route` member names (`prefix`,
  `interface`, `gateway`, borrowed from the captured policy IPv6 routes) and a default route kept as
  network `0.0.0.0` with mask `0.0.0.0`; a row outside these shapes makes the read fail loudly with
  the member's path. The router's own words for `no ip route` / `no ip static` on a row that carries
  `auto`, `reject` or a note are unchecked: kcc sends the key words only and the running-configuration
  read-back fails loudly if the row is still there.
- Raw request cost: one MCP `kcc_rci_batch` request (raw toolset, a role holding `RawRci`, confirmed)
  validates every item against four catalogs (the three embedded firmware lines and the router's
  own) and then runs the change workflow. Measured on a debug build against the fake router, so
  load-dependent (release timings not measured): 225 KB (8 valid write-class items) took about 7 to
  11 s of CPU, 900 KB (32 items) about 45 s, and 64 valid `show` items (194 KB) about 5 to 7 s, or
  about 27 to 52 ms per KB. The Web console check of 50 valid items costs about 1.6 to 3.2 s per
  request, and six in parallel delay `/healthz` by about the same. Accepted for this release: the
  `raw` toolset is opt-in (`[mcp] toolsets` defaults to `["core"]`), every mutating raw tool needs
  `RawRci` and a confirmation (a holder can already send arbitrary configuration changes), the cost
  is linear, and memory stays bounded (900 KiB per item, 64 items). Follow-up, in order: (a) run the
  Web console check and send on the blocking pool, and rewrite the MCP `kcc_rci_batch` loop per item
  while keeping "authorize item N before validating item N+1"; (b) a localized "could not check"
  message in the six locales for a failed blocking task; (c) lower the per-validation cost
  (`Catalog::risk` pattern matching, the secret classification in `ValidatedRequest::capture`,
  path-string allocations); (d) an optional total byte budget per MCP batch (at about 30 ms per KB a
  request must stay under about 150 KB to stay under 5 s in a debug build).
- Route-wipe guard: it restores the routes it saved through the typed route model, which has no
  `auto` or `reject` (`crates/kcc-domain/src/routing/change/restore.rs`, `UNSUPPORTED`); every route of
  the captured router has both, so a broad clear would be reported with the first restore failure
  instead of putting those routes back.
- Members the router fills that no table shows (`crates/kcc-web/tests/real_config_pages/not_shown.txt`,
  rows marked `BACKLOG`): per page, the ones that need an owner decision on a column. Clients:
  `access`, `description`, `firmware`, `first-seen`, `http-host`, `ip6`, `link`, `security`, `ssdp`
  (the device's own name, maker, model and type, set on few hosts; the page has no detail view, and a name can
  identify a person, so a view must keep `redact_clients_in_mcp` in mind: the MCP clients read already returns
  it with the name pseudonymized), `ssid`,
  `system-mode`, `traffic-shape`. DHCP bindings: `device`, `mode`. DNS routes: `comment`. Firewall:
  `description`, `protocol`; UPnP: `interface`, `policy`. Internet and
  Interfaces: `encryption`, `fail`, `ipv6`, `link`, `mac`, `mask`, `mtu`, `port`, `priority`,
  `remote`, `role`, `security-level`, `session-id`, `ssid`, `state`. Mesh: `backhaul`,
  `fw-release`, `fw-release-available`, `fw-update-sandboxes`, `port`. Schedules: `action`. Storage:
  `DEVICE`, `DEVPATH`, `manufacturer`, `product`, `serial`, `size`, `state`, `usb-version`. VPN:
  `address`, `description`, `link`, `mask`, `mtu`, `priority`,
  `security-level`, `state`, `wireguard`. Wi-Fi: `description`, `ipv6`, `link`, `mtu`, `security`,
  `security-level`, `state`. Found when the check began to read the text of table cells instead of
  the whole page: Clients: `dns-filter`. Interfaces: `auth-type`, `description`, `group`, `usedby`, `via`.
  Internet: `auth-type`, `description`, `id`, `interface-name`, `via`. Wi-Fi: `auth-type`, `type`.
  Firewall: `acl`. VPN: `type`. Storage: `subsystem`.
- Whole-node removal: a read-back of a change that removes a top-level node entirely (for
  example the last WireGuard server interface) gets the not-found status from the router and
  fails with an RCI error instead of verifying the removal (`crates/kcc-app/src/workflow_verify.rs`,
  `fetch`).
- `crates/kcc-domain/src/firewall/read.rs` reads `show rc access-list` as a whole node; a
  router without any access list probably answers not-found for it (not checked).

- The command forms the planners and the catalog build from the manuals have never reached a real router. These are the order of `ipv6 route <prefix> <interface> <gateway>` and the `ip route` metric on 4.3, the `system log server` and `wireguard peer endpoint` forms, planning an interface as `interface down`, the `interface <name> vlan-id` line the segments send, the host-name form of `ip http proxy upstream` (typed in the catalog as a host name), the firewall reorder form `access-list <name> rule <index> order <position>`, and `no ip dhcp pool <name> dns-server` (the fake router's rule for it was relaxed to accept the bare leaf).
- A same-value rewrite of a router account, PPP or Wi-Fi secret is reported as "did not change" because the md5 and `ns3` encodings are deterministic and kcc cannot tell it from an ignored write. This follows from the algorithms and the fake router, not from hardware.
- The end-to-end driver (`deploy/podman/e2e.sh`) was proven against the fake router and, in container mode, against a podman image. A real `workflow_call` run of the release workflow, a tag push and the required status checks (set in GitHub) cannot be exercised from a checkout.

- The Windows path for sealed credentials and key files (owner-only ACLs, `crates/kcc-app/src/persist/windows_acl.rs`, checked by `crates/kcc-app/tests/windows_acl.rs`) runs in CI on GitHub's `windows-latest` runner (Windows Server 2025), as does the whole test suite, under a non-elevated token; the macOS leg runs too. Still not verified: a real user's Windows machine (domain-joined accounts, redirected profiles, antivirus, non-NTFS volumes) and a real macOS or Windows deployment of `kcc serve`.
- Whether a real router answers 404 to `GET /rci/system/reboot`, and whether the scheduled-reboot fallback (extender, access-point and repeater modes) and the native fail-safe timer behave as the manual describes (`spikes/live-router/RESULT.md:21-23`, probes 7, 7b and 8, are marked NOT-RUN).
- Whether a real router executes a space-joined root key such as `{"system reboot":{}}`, and whether it accepts an empty object at a namespace (the raw request rules in `docs/SECURITY.md` are written to be safe either way).
- Whether the members of a real LAN bridge are `include` or `inherit` lines (`crates/kcc-migrate/src/rules.rs`). A real `show interface` answer is keyed by interface name on KN-1811 5.1.10.
- Whether a real router refuses an `include` of an unknown member, accepts WireGuard leaves on a bridge, or deletes `Bridge0` (`crates/kcc-domain/src/interfaces/guard.rs`).
- The shape of a real `show running-config` answer (`crates/kcc-domain/src/firewall/read.rs:73-84` reads it as text) and whether the router accepts every abbreviation the catalog allows.
- `crates/kcc-migrate/src/interface_names.rs:4` decides whether an interface name is physical or logical with a name-shape heuristic taken from the documentation. The unit test pins the documented shapes only.
- ndw4 sign-in has never completed against a real router. A KeeneticOS 5.2.2 router (Netcraze Ultra NC-1812) offers `x-ndw4-interactive` with only `endpoint` and `data` (no `realm`) beside a working `x-ndw2-interactive`, and refuses the login at the first ndw4 step (401, no `X-NDM-Data`) for the owner's account, whose password predates 5.2: the router holds no ndw4 form of it. Automatic selection then signs in with ndw2 on a fresh challenge, as the router's own web interface does (`Choice::Ndw4` in `crates/kcc-rci/src/auth_select.rs`, `Failure::login_refused` in `ndw4_failure.rs`), with one WARN per client `reason="login_refused"`. Needed: a live check of `auth = "ndw4"` with an account that has the ndw4 form (public reports: an account created, or given its password, on 5.2; such an account then loses ndw2), for the rest of the exchange, which only ever ran against the fake router: that the proof and confirmation POST to `/auth`, that the proof answers 401 with the signature in `X-NDM-Data` and the confirmation 200, what Argon2 cost the router asks (a public client reports 2 iterations over 8 KiB, under the default ceiling of 16) and that the cookie of the first answer survives the three phases (the router sets it with `Max-Age=20`). Until the vendor removes ndw2, an account whose password predates 5.2 signs in with ndw2 only; after that it needs its password set again on the router. The router seems to count the refused first ndw4 step toward its brute-force guard (default 5 failures in 3 minutes): after one sign-in its `show ip http lockout-policy` listed one source in quarantine. A client therefore remembers the refusal in memory (`Cache::login_refused` in `crates/kcc-rci/src/auth_ndw4.rs`, shared with the client's background sessions) and signs in with ndw2 directly until ndw2 refuses the password; the primary client, the read-only polling client and each detection run still learn it once each (no owner is shared between them), and `kcc-capture` signs in with two managers, so a capture run sends two refused steps. `auth = "ndw2"` avoids the refused step entirely. Also open: what the 4-character `data` parameter is for (nothing reads it).
- The default `[outbound] argon2_max_iterations = 16` (`crates/kcc-app/src/settings.rs`) is not verified on a real KeeneticOS 5.2 router. If a real router asks for more than 16 Argon2 iterations at ndw4 sign-in, sign-in fails with "router authentication cost exceeds local policy" until the operator raises the setting.
- `crates/kcc-domain/src/configuration.rs` (`SafetyMode::decide`) and `crates/kcc-app/src/workflow_fail_safe.rs`: an armed fail-safe timer names its `action` in `show last-change`. That is verified on one real KN-1811 on 5.1.10 only, and only for the idle timer: the shape right after an arm was never captured (a log of two attempts is consistent with `action` going from empty to `reboot` and back, nothing more). Only a retry of a management change (for example adding a router user) on a test device proves that the arm reads back as armed, that the changes then reach the router and their read-backs pass, and that the disarm reads back as off; a failed write now logs one `router write failed` line naming its family and cause class, which tells which of those did not hold. The 4.3 and 5.0 lines are documentation-based: kcc reads a boolean `active` there only when the router sends no `action`, and a router that reports no system mode and sends neither is refused (`router_mode_unknown`), which is the safe direction.
- System options (caption, CDN mode, zRAM, accelerator, conntrack limits, indicators, buttons, USB settings, port link settings): each one-line write is built from the catalog and the run-9 capture of a KN-1811 on 5.1.10 and has no live write proof. Unverified on hardware: (1) `show rc` after `system caption default` (kcc reads back that the old template line is gone, whether the router keeps a `default` line or drops it); (2) the `show rc` shapes after a write of `interface <port> speed|duplex|flowcontrol` and of `system led`, `system zram <size>` and a USB port (kcc proves them from the running configuration, which the assumed fake shapes only mirror); (3) what the `0` and `1` of the USB `system set` row mean and that `no system set <name>` restores the router's default; (4) whether `no system button <button> on <press>` returns a press to its default handler or stores a disabled press; (5) several controls on one LED (`multiple_input`); (6) the `link-group` pairing of two ports from one port's line; (7) that the CDN mode, zRAM and the accelerator apply only after a restart (taken from the router's own page). `show interface ethernet capabilities` was refused by the router in the run-9 capture and nothing documents its answer, so it is not read: the catalog's keyword sets (speed 10/100/1000/auto, duplex full/half/auto) are the bounds. `system usb <port> power shutdown` is not offered: the catalog's synopsis spells `system port <port> power shutdown`, so no line can be typed against it; the router's USB tab changes a named `system set` row, which is what kcc offers. Also unverified on hardware: (8) whether the router resolves `interface <number-key> ...` as well as `interface <GigabitEthernetN/N> ...` (kcc always sends the row's `id`, so this changes nothing it sends); (9) whether `cloud webui cdn auto` leaves a configuration line (the return to the default reads back `cloud webui cdn auto`, so a router that drops the line would fail that read-back after applying it); (10) the letter case the router accepts for a button handler or a LED name (kcc sends a listed name only in its listed spelling, and treats `Reboot` and `FactoryReset` as destructive in every case); (11) whether `ppe hardware` and `ppe software` can both be configured at once (kcc reads the other engine's line back after switching one on, so a router that keeps only one fails that read-back); (12) whether a written port link line replaces a longer line of the same setting (for example `flowcontrol on` replacing a configured `flowcontrol on send`; a `link-group` line with an argument, which the catalog does not list and is unverified on hardware; the longer-line check applies to all four settings, speed, duplex, flow control and link group): kcc reads back that the longer line of that port's setting is gone, as it does for an unsized zRAM line, so a router that keeps both lines fails the read-back after applying the change; the change then stays applied on the router, unsaved, with the recovery timer disarmed, so a reboot or a manual revert undoes it, and kcc reports a failed change; (13) whether 4,096 tracked connections is a safe floor on every model (it is kcc's own bound, the catalog gives none).

- Wi-Fi networks and radio options (`kcc wifi network ...`, `kcc wifi radio-option`, the Wi-Fi page) are built from the run-9 capture of a KN-1811 on 5.1.10 (the `mws wlan` groups of `show rc mws` and the radio members of `show rc interface`) and the catalog, and replayed against the fake router; no line was sent to a real router. Unverified: that a router accepts the lines of an added network in the order kcc sends them (`mws wlan <id>`, `ssid name`, `wpa psk`, `encryption`, `bind`, `band all`, `enable`) and shows them under `mws wlan <id>` in its running configuration the way the read-back expects (the committed real-shape running configuration keeps the group under a context `mws`, a real router prints it as one top-level `mws wlan <id>` context; both flatten to the same line); that `no mws wlan <id>` removes the whole group; that the `band` value `all` is accepted; that a router prints an 802.11r mobility domain as typed (case) and does not drop an option line that equals its default (an option turned off by `no` is expected as an absent line or a `no` line, the read-back accepts both); that the options of the interface-level access points of a network stay as the router derives them; that a router with the Wi-Fi system but no 802.11r key still takes `mws wlan <id> ft iapp key`; that the length rules of the Web dialogs (the 802.11r key, 8 to 64 characters) match the router's; multi-link operation (`mlo enable`) is not set on the owner's Wi-Fi 6 router and was never captured; `vht` (256-QAM) is read as a plain configuration line and shown only, because the catalog has no `no` form for it (`catalog/5.1/interface.json` lists it as a router-observed action); the per-band skip lists (`ft|rrm|mlo skip-band`) and 802.11v have no typed operation.

## Dynamic DNS and wireless access lists: unverified on hardware

Both rest on a capture of a KN-1811 on 5.1.10 that holds one profile with only
`send-address`, no profile password and no interval, and lists with no entry but a segment's
(`show rc dyndns`, `show dyndns`, `show dyndns updaters`, `show rc interface`).

- The printed form of the other profile options and of `update-interval` is taken from the
  manual's words (`dyndns profile <name> <option> ...`, `update-interval D days H hours M
  minutes S seconds`); a router that prints the interval another way fails the read-back of a
  change that was applied. Read a profile after one real change on `kcc-diag`.
- Whether the router starts updating a profile when its `type` line arrives (kcc sets it
  last) or only once `domain` and `type` are both there is not known.
- A profile line is sent in the full form `dyndns profile <name> <option> ...`, which creates
  the profile with its first option; the router's own UI may send the context line alone.
- `dynu`, `regru` and `rucenter` are offered by a 5.1.10 router and unknown to the command
  catalog, so kcc shows them and cannot set them. The catalog has no way to extend a keyword's
  values from the router yet, and listing 10 of the router's 12 services is a catalog data
  question for its own unit: until then an edit of such a profile keeps its service, and only
  the "No service" choice (or `kcc dyndns service <name> --clear`) removes it, after which kcc
  cannot put it back.
- A domain name, an account and an update URL are sent and read back as typed; a router that
  keeps a domain name in lower case would fail the read-back of a change of letter case. The
  edit dialog has no seconds field: an interval with seconds is left alone unless its days,
  hours or minutes change, and is then sent without seconds.
- The failure after a change that applied and failed its read-back leaves the profile for the
  operator to remove: the conflict check compares a state that change moved.
- A list's addresses are read back by the addresses sampled (at most eight) plus the one
  changed; a router that drops one other address of a long list is not noticed.
- Whether the router keeps an access list's type line when it is `none` in the configuration
  text is not known; a router that omits it would fail the read-back of a change to `none`.
- Clearing a list is one line per address and continues past a refused line: with three
  addresses, when one `no ... address` line is refused, the other two are gone, the refused
  one stays and the change ends with the router's refusal (its read-back is not reached), so a
  whitelist can be left shorter than it was with no compensation.
- Setting a whitelist over a list with no address asks first on every interface. Removing the
  last address of a whitelist, or clearing one, leaves the same empty whitelist and is still a
  plain write on an access point kcc does not reach the router through (the Web asks for the
  interface name typed before a clear); the CLI and MCP do not ask there.

- Mesh settings and the B7 extras are built on the capture where it exists and on the catalog where it does not; check on a test router: `mws backhaul shutdown` (the captured `backhaul` object was empty, so the `shutdown` member of its read is assumed), the `schedule` member of `show rc components auto-update`, `mws member <id> update channel <channel>` (a migration holds it, assuming it names that member's node; whether it is node-bound is not verified), `components list-sandboxes` (a POST typed as an action in the catalog, not in the standing live protocol; its answer shape is assumed), `ndns get-update` and its reply (the transfer-code issue side; the booking side `ndns book-name <name> <domain> <hex code>` follows the manual), `ip http proxy <name> security-level private|public` with `auth` (the entry shape is captured, the writes are from the manual), and the added-entry lines `ip http proxy <name> upstream|ssl redirect|domain ndns` that the proxy addition sends as one batch before `security-level public` (whether a router creates the entry from the upstream line alone is not verified, the addition sends the bare `ip http proxy <name>` line first), the `profile` rows of `dns-proxy filter assign host` (only `preset` rows were captured) and `show ip conntrack` (not in the catalog, never read; the IPv6 text table is captured).
- Mesh settings and KeenDNS, further to check on a test router: that `ip http proxy <name> auth` is accepted before `security-level public` and `no auth` after `security-level private` (the order that never publishes an entry before it is protected), that the router answers a line that sets what an entry already holds (kcc sends none to an existing entry; an addition sends `security-level private` outright before `auth`, in case a new entry starts public, and reads it back only as the entry not being public, because the running configuration may leave the default level out; the options and removal of an entry read at most four neighbours back, and the Web page renders every entry with no cut), what `components list-sandboxes` answers when sent as a parser line (asked only by the Web channel dialog, as an audited change; its answer is read for the catalog's channel words, whatever its shape), what `ndns get-update` does beyond issuing a code, and that `show rc ndns`, which the router refused in the capture, is what a booking's read-back needs (`kcc keendns book` may report it did not apply on such a router).
- KeenDNS access mode, windows no check can close because RCI has no conditional write: an edit by somebody else between a change's own conflict check and the router running its line is overwritten, one that lands while the restoring change is on its way is overwritten with it, and one after the second change's read-back is not noticed. A first change that failed after the router accepted its line (a read-back, the connection) is put back when the entry then holds exactly what it set, which cannot be told from somebody else's identical edit made in the same instant. Closed, and pinned by tests: a first line the router refuses leaves nothing to undo, and an edit made while the first change is read back stops the second change (the entry is read again right before it is sent).
- Left out of B7: the application filter assignment (`ntce filter assign host`, family D1), the Storage and domain-name dashboard cards (the poller does not read them), the Dashboard settings and other cards that only restate what the UI draws.

## Entware: unverified on hardware

None of the Entware work has run against a real router. These facts rest on the manuals and the fake router (and a fake Entware SSH server). The owner-run suites in `crates/kcc/tests/live_entware.rs` are meant to check them, each with `cargo test -p kcc --test live_entware -- --ignored --exact <name>`:

- `live_entware_probe` (read-only): needs `KCC_LIVE_URL`, `KCC_LIVE_LOGIN`, `KCC_LIVE_PASSWORD_FILE`, `KCC_LIVE_ALLOW_SERIAL` and `KCC_LIVE_TARGET_CONFIG`. It records `show media`, `components list`, `show rc` `opkg`, `show version`, `kcc entware status` and the shape of one `show log` record.
- `live_entware_setup`: the same variables plus `KCC_LIVE_ALLOW_WRITE=1`, `KCC_LIVE_ENTWARE_SETUP=1` and `KCC_LIVE_ENTWARE_DRIVE` (the `opkg disk` argument of a spare drive, exactly as `kcc entware status` lists it). It installs Entware on that drive, never saves, and records the installer's log lines.
- `live_entware_ssh`: the base variables plus `KCC_LIVE_ALLOW_WRITE=1` and `KCC_LIVE_ENTWARE_PASSWORD_FILE` (the Entware root password; the installer's default is `keenetic`), and optionally `KCC_LIVE_ENTWARE_PACKAGE` (default `nano`, which must not be installed before). It probes port 222, then 22, enrols, lists, installs and removes the package, checks one service and always revokes kcc's key.

All three need a `test_device = true` profile named by `KCC_LIVE_TARGET_CONFIG` and an allow-listed serial (see the live env contract in `AGENTS.md`); a missing variable logs `live-skip:<reason>` and the test passes, so a green run without evidence files in `.omo/evidence/live-entware-*.json` proves nothing. Each line names the check:

- Component ids `opkg` and `ext`. The KN-1811 5.1.10 list also shows components that are not installed (an entry without `installed`); the ids are unchecked. Check: `live_entware_probe`.
- The real `show media` fields (label, uuid, `initialize-supported`). The KN-1811 5.1.10 capture shows media keyed by name with `initialize-supported` on the medium and label, uuid and `fstype` on each partition; other models and lines are unchecked. Check: `live_entware_probe`.
- Whether `show rc` returns the `opkg` settings in the shape the fake router uses. A KN-1811 5.1.10 without Entware answers not-found for the `opkg` node, which kcc reads as no settings; the shape with Entware set up is unchecked. Check: `live_entware_probe` (only with Entware set up; the suite reads, it does not remove).
- The install log markers on 5.x, and the `Opkg::Manager` component tag of the installer's lines. Check: `live_entware_setup` records them.
- SSH port 222 against 22. Check: `live_entware_ssh` tries 222, then 22.
- The `/opt/etc/dropbear/authorized_keys` path. Check: `live_entware_ssh` (a passing bootstrap). Its permissions are not read back by any suite; the enrolment script sets them (`chmod 700` on the directory, `600` on the file) and that stays unverified.
- Whether `dropbearkey -y -f /opt/etc/dropbear/dropbear_ed25519_host_key` prints the key kcc pins (the Web page and the guides send the administrator to it for the out-of-band check), and whether Entware's dropbear leaves a `dropbear_ed25519_host_key.pub` file on the drive. Check: compare the fingerprint `live_entware_ssh` records with the router's own; no suite does it.
- That `grep`, `mv`, `chmod`, `touch`, `mkdir` and `printf` exist in the Entware exec environment (kcc sets `PATH` explicitly). Check: `live_entware_ssh` (a successful bootstrap implies them; a failure reports the exit code).
- The init.d actions and exit codes per `rc.func`: `check`, 8 when the service is disabled, 255 on failure. Check: `live_entware_ssh` runs `services list` and `check` of the first service; no suite exercises exit 8 or 255.
- The `component` and `process` prefixes that Entware services produce (the installer's prefix is recorded by `live_entware_setup`); the raw `show log` record shape is confirmed on KN-1811 5.1.10 (`id`, `ident`, `timestamp`, `message`). Check: no suite reads a service's log.
- That `opkg chroot` breaks kcc's paths, so kcc refuses while it is on. No live suite turns chroot on (it would cut SSH management); the refusal is proven only against the fake.
- Whether dropbear kills the running command when the channel closes. No live suite checks it.
- NetcrazeOS parity: that all of the above hold on Netcraze routers. Check: run the three suites against a Netcraze test router; no suite is specific to it.
- Whether `media initialize ext4` is accepted as `media <name> initialize ext4`, what `show media` reports while it runs, and whether a router that already shows ext4 answers the old filesystem right after accepting it (`storage::wait_initialized`, `crates/kcc-domain/src/storage.rs:220`, returns on the first read that shows an ext4 partition of the medium, so it could return before the wipe). No suite runs it: `live_entware_setup` needs a drive that is already prepared.
- Whether the router's `show rc` returns an `opkg` object after every opkg setting is removed (the read-back of a removal expects one: `PresencePredicate::Absent` in `crates/kcc-domain/src/entware/writes.rs:116`). No suite removes Entware.
- Whether the router matches `opkg disk` labels and medium ids case-insensitively. kcc's guard compares ids and labels case-sensitively but uuids case-insensitively (`crates/kcc-domain/src/storage.rs` `admit`, `entware/drives.rs` `resolve`), and when one medium's label equals another's uuid the uuid wins; an ambiguous label or a duplicated uuid resolves to no drive, so the guard is off for it. kcc's own planners never write such an `opkg disk`; a hand-made one would not be guarded. Hardening: compare ignoring ASCII case and treat every matching medium as the Entware drive.
- Whether the real router's `show log` always answers JSON (KN-1811 5.1.10 answers `once: true` with the JSON record list). The setup treats a text reply as an empty log, so a router that always answers text makes the job time out with `MarkerMissing` (fails closed), and `service_log` returns an empty list for a text reply, which a surface cannot tell from "no records".

## MCP authentication: not built yet

- The kit's authorization-server proxy for external identity providers, once the kit has a localizable consent page.
- Client ID Metadata Documents (CIMD).
- Signing-key rotation.
- OIDC discovery and `id_token`s.
- Confidential clients.
- DPoP or certificate-bound tokens.
- Web editing of the main listener's bind address, port and TLS files.
- An rmcp-server-kit release that uses `jsonwebtoken` 12, so the D-RSA ignore can be removed.

## Entware and MCP sign-in: known residuals

Found while building and reviewing the Entware and MCP work. None is a security hole; each stays open for the reason given. Live checks are named in "Entware: unverified on hardware" above.

### Entware enrolment and SSH

- Re-bootstrapping an Active router saves a new key and marks the record Pending before the router is contacted (`crates/kcc-domain/src/entware/ssh/enrol/install.rs`, `run`). One wrong password, an unreachable router or a host-key mismatch demotes a working enrolment and replaces the local key; kcc's old line stays on the router until a new probe and bootstrap succeed. The Web asks for a ticked box, the CLI for `--yes`, and the guide says so; a design that keeps the old key until the new one works would change the plan's order of steps.
- An audit append failure in an SSH flow is logged at WARN and does not change the step's result (`entware/ssh/report.rs`). Failing closed would need the workflow's `audit_pending` style. A dropped request future (a client that disconnects, the MCP read bound of 90 s) leaves no audit entry for a command that already reached the router; a drop guard that queues a `cancelled` entry would close it.
- `set_port` and `set_enabled` (`crates/kcc-domain/src/entware/ssh/enrol.rs:258,278`) are not audited, the plan's event list having none for them; with `disable` they take the router write lease, so a running 15-minute setup job refuses them with RouterBusy.
- Sealed SSH files are read with an unbounded `fs::read` (`crates/kcc-app/src/entware_ssh.rs:194`); a 64 KiB cap would bound a damaged or planted file. `forget` leaves the `.<id>.*.tmp` crash temporaries, and a directory planted at `<id>.ticket.sealed` makes it fail (both need write access to the state directory). A ticket's expiry is wall-clock time, so a clock stepped back extends it. A Web delete whose `forget` fails shows success and logs at error; the CLI exits 1 after the profile is gone. An inner-record malformed JSON path has no test (reachable only with the master key).
- The `authorized_keys` scripts follow a pre-planted `/opt/etc/dropbear/authorized_keys.kcc` symbolic link (`crates/kcc-ssh/src/command.rs`): planting it needs root on the drive, so it crosses no boundary. A leading `rm -f` would close it, but the scripts are fixed character for character by the plan.
- `ops::update` treats a non-zero `opkg update` exit as `UnexpectedOutput`; the fake has no failing update, so no test pins the rule. `ops::job::start` audits nothing when it refuses a caller without `Destructive` before the job starts (the surfaces audit their own refusals), and `service_log` is not audited (an RCI log read like the others). `pool.acquire` waits without a bound, so surfaces put their own deadline on reads (25 s) while a 600 s mutation holds the router's session. A service's exit 8 from `stop` maps to `ServiceDisabled`. `Package.version` can carry control characters from the router: the CLI and MCP strip them and the Web escapes its output.
- The masker for service log records is the config-text masker `kcc_config::mask::redact_text`: for a role without `RevealSecrets` it leaves `password=<x>`, `login token <x>` and `ip http password <x>` visible. A log-specific rule belongs in `kcc-config`. `service_log` returns an empty list for a non-JSON reply, so a surface cannot tell no records from an unreadable log.
- russh-cryptovec calls `mlock` and `munlock` on every key buffer and ignores failures, and russh logs through the `log` crate, not `tracing`. The container's seccomp profile (`deploy/podman/seccomp-kcc.json`) has the default action `SCMP_ACT_ERRNO`, so a missing allowance makes the calls fail with an error russh ignores instead of killing the process; the regenerated profile lists them (the container e2e of todo 18 runs the SSH leg under it and its trace showed both). kcc installs no `log` bridge of its own (no `LogTracer` in `crates/*/src`); whether the kit's subscriber forwards `log` records is not verified, and the byte tests capture them through tracing-subscriber's `tracing-log` feature to prove no secret passes.
- docs/SECURITY.md ("The password") says russh copies the Entware password into a plain String for its authentication request and does not zeroize that copy. In russh 0.65.4 (and 0.65.2) the copy lives in auth::Method::Password, whose Drop zeroizes it (src/auth.rs, impl Drop for Method), so the statement may be over-stated. It is not verified either way: the encoded copy in the client's write buffer and the copy made by the authenticate_password call (crates/kcc-ssh/src/transport.rs, authenticate_password) were not traced. Check both against the russh source, then correct or keep the SECURITY.md sentence. SECURITY.md is unchanged on purpose: an over-cautious claim costs less than an over-claim.
- The container's seccomp profile now allows `ioctl` without an argument filter, because the traced `FIONBIO` calls (non-blocking sockets for the loopback JWKS listener and the listener health probe) share the syscall with the terminal probe; `cargo xtask seccomp gen` has no argument filters. Restricting `ioctl` to `FIONBIO` and `TCGETS` would need a generator feature.
- The Web, CLI and MCP each build their own `SshServices` and session pool (`kcc-web/src/system_pages/entware_ssh.rs:87`, `kcc/src/cli/dom_entware_ssh_gate.rs:92`, `kcc/src/server_services.rs:174`), so the one-session-per-router and four-in-all limits hold per front end, not per process.
- MCP reports every `EntwareError::Ssh` and `RevokeFailed` as `router_unreachable` (`crates/kcc-mcp/src/domains/write/entware_ssh.rs:269`), host-key mismatch and rejected sign-in included, because `kcc-mcp` may not depend on `kcc-ssh`; the audit entry keeps the exact reason. `kcc_job_status` needs only `Read` to read an `entware.ssh.*` job record, whose failure message may name the package.

### Entware setup, settings and pages

- The setup commits every staged component change, including ones queued before it (`components preview` need not report nothing staged); a "components pending" refusal would be a plan change. The setup's preflight reports unsaved changes and a running fail-safe after the installer, drive, disk and component checks, which changes only which error comes first. `DriveChoice::InternalStorage` is accepted whenever Entware is possible (the status model has no internal-storage flag), and `SetupFailure::CancelledBeforeInstall` has no test. Direct POSTs of chroot, time zone, DNS override, startup script and remove on a router where Entware is not possible (the fake NC-3013, for example) are accepted, because the planners do not check the status.
- The Entware page region is not read again when the setup job ends: the done line offers Save, and a reload shows the new settings. The second acknowledgement for the drive Entware runs from is a query flag (`entware_ok=yes`) that a crafted same-session POST can carry; the household DNS sentence stands beside the control, not inside the typed-name dialog. The default-password warning shows only in the enrolment answer (the record keeps no flag), and an unreadable SSH record shows neither Revoke nor Forget here (a direct POST to `/disable` works). A direct `probe` POST with SSH management off still reads the host key.
- The shared typed-name dialog stays open over a started job on the Components page (`crates/kcc-web/src/system_pages/component_commit.rs`, `commit`; the Entware setup closes it with `respond::close_dialog`). Its initial focus is on Close, not the password field, and its input edge is faint in dark mode.
- CLI: an empty or newline-only password file sends one empty-password attempt (shared with `router add`), a BOM and surrounding spaces count as part of the password, `--json` does not print the Active re-bootstrap and `router remove` notices (`--yes` is still required), after `ssh disable` the key line stays on the router and `router remove` no longer warns, and a stalled RCI makes the SSH commands exit 6 with the generic RCI text after 10 s. The exit-4 headline "rejected before anything was sent" also prints for an unknown package or service, although one listing was read. The chroot warning prints before a busy refusal. The `kcc` CLI and `kcc serve` need a main-thread stack of about 768 to 784 KiB (measured with `ulimit -s`; 776 KiB passes and 768 KiB overflows for `kcc serve` with OAuth), against Windows' 1 MiB: every new command family and `block_on` arm raises it, so box big futures and re-measure.
- MCP: JSON schemas carry no `maxLength`. The tool-count cap (`tools().len() <= 83` in `crates/kcc-mcp/src/tests/gates.rs`, `domain_tools.rs` and `preset_tools.rs`) is full at today's 83 tools (`kcc_rci_help` took the 73rd, `kcc_ntce_read` and `kcc_ntce_write` the 74th and 75th, `kcc_dyndns_read` and `kcc_dyndns_write` the 76th and 77th, `kcc_apps_read` and `kcc_apps_write` the 78th and 79th, `kcc_nvox_read` and `kcc_nvox_write` the 80th and 81st, `kcc_monitor_write` the 82nd; its reads are operations of `kcc_diagnostics_read`, `kcc_backup_delete` the 83rd); a tool beyond the 83rd needs a new cap.
- `kcc_job_cancel` for an Entware job now needs `Destructive` on the router; other job kinds keep `Write`.

### MCP settings and listeners

- A `ManageMcp` role below `admin` cannot hand out roles it does not cover, but a mapping that names a role that does not exist yet is skipped by the ceiling and would be handed out if such a role is created later; the CA upload ceiling is checked once by the Web handler (settings changes re-check at commit); the kit trusts the uploaded identity provider bundle in addition to its built-in roots; `allowed_algorithms` empty accepts RSA tokens (the kit default, ignored under D-RSA); the issuer is kept as a URL, so a bare host gains a trailing `/`; the JWKS host that does not resolve when the listener is built passes the pre-screen. All are documented in `docs/SECURITY.md`.
- The dedicated listener's self-signed certificate is made once (`crates/kcc/src/server_tls_dedicated.rs`, `ensure`), so a later change of `bind` or `public_url` keeps the old names until its files are deleted; the pinned health check passes while clients that check names fail.
- The supervisor's `Termination::install()` runs before tracing starts, so its "cannot install" warning is never printed. The test for a restart that cannot bind again (M8) runs only on hosts with a route to 192.0.2.1 and logs `live-skip` elsewhere.
- A live apply is unaudited when the request future is dropped after hand-over (`crates/kcc-web/src/admin_mcp/flow.rs`); an empty reset candidate is answered saved and audited as `success` with `changed: []` and bumps the revision; the restart progress is one global slot that races between concurrent restarts; a `kcc serve` stop during a restart leaves the page at "restarting" until its poll deadline, which then shows the timeout; the refresh lifetime shows as `7days`.
- `KccMcp` keeps the `get_tool` that the rmcp `#[tool_handler]` generates ungated, so a tool a tightening removed still resolves its input schema there; the call itself is refused. Gate it if a later rmcp dispatches through `get_tool`.
- The persistence layer parses state files into `serde_json::Value` first, so a duplicate key in a state file (for example `"read_only"` twice) is accepted with the last value winning, for every state document (`mcp_settings.json`, `roles.json`, `api_keys.json`).
- A hand-edited timestamp of year 10000 or later makes `humantime`'s `Display` fail: `Timestamp::at` now returns `None` for it, but `crates/kcc-web/src/config_page/backup_rows.rs:150` (`stamp`) still calls `.to_string()` on it and would panic on a backup file whose name carries such a time (a planted file; it needs write access to the state directory).

### kcc sign-in (OAuth) and client certificates

- The fair per-source eviction of pending authorization requests still yields to 1024 or more distinct sources (an IPv6 /54 is enough): the store is bounded and evicts the oldest request. A "refuse new requests when full and every source holds one" policy would keep live requests at the cost of refusing new sign-ins during a flood. The limiter's counters are per address, held as keyed hashes in memory. Listed as a limit in `docs/SECURITY.md`; no live test, the flood is proven by `serve_oauth` on Linux only (127.0.0.0/8 aliases).
- A replayed code does not revoke the grant already issued from it (RFC 9700 recommends it), reuse detection keeps 16 rotated refresh hashes (`MAX_PREVIOUS`, `crates/kcc-app/src/mcp_auth/grants.rs:33`; an older reused token is refused as unknown but does not revoke the family), and the 50-client limit counts admin-registered clients, so unauthenticated registration from several addresses can block an administrator's pre-registration for up to 24 hours (exempting administrators is open). The limiter shows one cosmetic empty entry when full.
- The per-call cache of `users.json`, `mcp_oauth_grants.json` and `mcp_oauth_clients.json` is keyed by (inode, modification time, size) (`crates/kcc/src/server_mcp_auth/principals.rs`): a same-size, same-mtime in-place rewrite is not seen. Every kcc writer renames, so only someone with write access to the state directory can produce it; adding the change time on Unix would close it. A symbolic link in place of a state file is followed (the `StateStore` behaviour), which also needs state directory access.
- Deleting an account does not revoke its grants: kcc refuses their calls, but the Connections tab lists them under the old name until revoked. An account that must change its password cannot resume the client's pending request after the change. `/oauth/token` checks a refreshed grant's resource after rotating, so a listener that stopped serving the resource leaves the grant dead until it expires. The CLI exits 2 for "nothing to revoke", under the headline "The command line is incomplete or invalid" (a dedicated not-found class would be a new exit code).
- Client certificates: the probe could prove the right CA is loaded by comparing the CertificateRequest root hints with the stored CA subjects. Audit actor ids are cut at 64 bytes and the kit allows Unicode letters in a name. A certificate with no CRL distribution point under a CA with none is never revocation-checked. A browser with a certificate from another CA is refused at TLS on an optional main listener. The Web decides "in use" for a CA from the effective settings and the supervisor from the running generations; both directions are safe.
- The kit's authorization-server proxy, CIMD, key rotation and the rest of the list above are open features, not residuals. The signing key is made once and never rotated.
- Admin pages: the shared admin `.panels` grid leaves empty space under the shorter card of a row; the tab strip scrolls sideways on phones and is cut off at 390 px ("Notif...") with only a thin scrollbar as a cue (pre-existing). Native file inputs of the VPN import dialog (`kit_form.html`) and of the migration source step (`migrate_source.html`) overflow 320 px (pre-existing). `crates/kcc-web/src/admin.rs`, `admin_shared.rs`, `admin_keys.rs`, `auth.rs`, `lib.rs`, `admin_mcp/upload.rs`, `kcc-app/src/mcp_settings/client_ca.rs`, `kcc-app/src/mcp_settings.rs` (495 lines), `mcp_settings/update.rs` (382), `mcp_auth/grants.rs` (381), `kcc-web/src/admin_mcp/upload.rs` (355), `kcc-testkit/src/entware_ssh.rs` and several test `support` modules are over the 250-line guideline.

## Final review of the Entware and MCP work: candidates

Seven final-wave reviewers read the Entware and MCP work and listed what they saw but did not call a finding. Each bullet names where it is and why it was not fixed. UI items were seen in a browser against the fake router and are not re-run here; code places were opened and match. Items the reviewers raised that an existing section already holds were merged there: the household DNS sentence outside the typed-name dialog and the stale panels after a setup job (both in "Entware setup, settings and pages"), the 16 rotated refresh hashes and the unrevoked replayed code (in "kcc sign-in (OAuth) and client certificates", now with the `grants.rs:33` place), the files over the size guideline (that bullet now names the new MCP files), the year 10000 `humantime` panic (already listed under "MCP settings and listeners", `backup_rows.rs:150` is still unguarded) and `cargo mutants` needing relaxed lints (in "Tests", now with the `mutants.toml` idea).

### Security-adjacent

- A token whose grant was revoked still completes the MCP `initialize` handshake (HTTP 200) until the JWT expires; every tool, resource and prompt call is refused at once (`forbidden`). Documented in SECURITY.md "Revocation latency". Closing it would mean refusing `initialize` too, which the per-call check design of todo 31 does not do. Owner decision pending.
- Every RCI POST, the Entware install POST included, is sent as `RequestKind::PostRejectedBeforeBody` (`crates/kcc-rci/src/engine.rs:355,372`), so one transparent replay is allowed after a router 401 (`crates/kcc-rci/src/session.rs:68,76`). The 401 proves the router refused it before reading the body, so the replay is safe by that contract; a literally non-replayable kind for the install POST would not rely on it. The plan item D-10a asked for the stricter kind, so either change the kind or record the choice as an owner-accepted amendment.
- The OIDC CA upload is not treated as safety-reducing: it asks for no password re-entry, unlike the other identity provider fields, which `reduces_safety` lists as `KeyPath` entries (`crates/kcc-app/src/mcp_settings/update.rs:281-318`; the upload goes through `crates/kcc-web/src/admin_mcp/upload.rs`). A CA that signs the identity provider's key set decides who may sign in, so it arguably belongs in the same class.
- The ed25519 seed of a generated SSH key comes from `rand::rng()` (`crates/kcc-ssh/src/keys.rs:117`), a CSPRNG seeded from the operating system. The guidelines ask for the operating system source for key material, and `mcp_auth` already uses ring's `SystemRandom`. Switching to `rand::rngs::OsRng` or `getrandom` is a one-line change.
- The generated MCP signing key is dropped without wiping: the PKCS#8 document and its base64 copy in `crates/kcc-app/src/mcp_auth/signing.rs:215-229` are plain values, while the loaded path uses `Zeroizing`. Memory hygiene only.
- `crates/kcc-ssh/src/transport.rs:233-245` tries each admitted address with a bare `TcpStream::connect` and no per-address bound, so a black-holed first address spends the whole connect timeout and later admitted addresses are never tried. Fails closed; the fix is a bound per attempt.
- The protected-resource metadata `resource` follows the request host (`http://127.0.0.1:<port>/mcp` while the issuer says `localhost`). Both names are accepted for the same listener, other hosts and paths get `invalid_target`, and no security effect was seen. It could confuse client setup, so the setup guide could say which name to use.
- An API key may be named `kcc-account`, the reserved role's name (`is_valid_key_name`, `crates/kcc-app/src/api_keys.rs:141`, checks only characters and length). The key keeps the role it was created with, and the reserved role itself cannot be created, so no impersonation path was found. Cosmetic, but a reserved-name check would remove the doubt.
- `/ui/admin/mcp` matches by prefix, so `/ui/admin/mcpX` also asks for `ManageMcp` (`crates/kcc-web/src/authz.rs:267`). That is stricter than needed, not looser; an exact segment match would be cleaner.

### Correctness and UX

- `kcc entware status` lists a drive as `initializable` on a 5.0 router whose catalog has no `media initialize` (`crates/kcc-mcp/src/domains/entware.rs:112`, `crates/kcc-web/src/system_pages/entware.rs:237`). The command itself is refused correctly (exit 4, nothing sent), so only the status and the action disagree.
- MCP maps every non-argument refusal of `kcc_entware_write setup` (not possible, unsaved, fail-safe, already set) and the Entware-drive refusal of `kcc_storage_write` to the generic `conflict` code (`crates/kcc-mcp/src/domains/write/entware.rs:229`); the reason reaches the server log, not the client.
- `kcc entware ssh repin` (and bootstrap over an Active enrolment) with `--confirm-destructive` but no `--yes` answers "Not confirmed ... use --yes, or --confirm-destructive" (`cli-confirm-missing`, `crates/kcc-i18n/locales/en/cli.ftl:24`), which names a flag the user already gave.
- `kcc entware packages install nano` for a package the feed does not have answers "The router did not apply the change: reading it back still shows the old value" (exit 6, `cli-error-not-applied`, `cli.ftl:93`) instead of naming an unknown package.
- `kcc apikey create --expires-in abc` answers "API key expiry must be after its creation and at most ten years ahead" (`crates/kcc-app/src/api_keys.rs:125`) for a duration that does not parse. Exit 4 is right; a parse message would be clearer.
- The destructive dialogs of Entware setup and storage initialize use the generic text "This can erase data or restart <router>" (`web-kit-confirm-destructive-text`, `crates/kcc-i18n/locales/en/web.ftl:489`) and never name the drive. With no pre-selected drive this matters less, but naming `storage:/` would make the internal choice explicit at the last step.
- The "nothing chosen" refusal of Entware setup shows in the outcome region at the top of the page, not next to the drive fieldset, and the fieldset gets no `aria-invalid` or focus. The form sits far down the page, so on a phone the message can be off-screen. A native `required` on the radio group would also save the round trip.
- A refused sign-in change shows the generic "check its address and certificate" (`web-admin-mcp-restart-unusable`, `web.ftl:2335`) while the real reason (for example the identity provider's JWKS host is loopback) is only in the log. An IP address as issuer is refused with "does not fit the other MCP settings" without saying why.
- The MCP page keeps showing the last failed apply ("The main listener cannot start with these settings ...") as an error notice on every load, also after later successful saves.
- A signed-out visitor who chose `ru` gets a Russian login page, then the consent page switches to the account's locale (`crates/kcc-web/src/oauth_consent.rs:146,168`).
- `kcc mcp connections list` and `clients list` print Unix seconds in the time columns (`crates/kcc/src/cli/mcp_connections.rs:123-124`, `mcp_clients.rs:103`), while the Web shows UTC dates.
- The Web connections table gives a grant no id, so two grants of one client differ only by time.
- The Delete dialog of an MCP client uses the primary (blue) confirm button (`crates/kcc-web/templates/partials/admin_mcp_confirm.html:17`) while the row button is a danger style; the destructive confirm should use the danger style.
- A custom role without `Read` (for example only `ManageMcp`) lands on a 403 dashboard after sign-in and cannot change its language: `POST /ui/account/locale` needs `Read` (`crates/kcc-web/src/authz.rs:28-34`). The rule is older; the new role shape makes it reachable.
- In the `kk` locale at 1440 px the Revoke button of the MCP connections table overflows the content column by 12 px and is clipped (screenshot `F3-entware-mcp-mcp-connections-kk-light-1440-clip.png`).
- The SSH enrolment and re-pin step 2 (`crates/kcc-web/templates/partials/system_entware_ssh_step.html`) is an inline form with no Cancel; the ticket simply expires after 5 minutes.
- Text-link actions on the Entware and Connections pages, and the 20 by 20 px radio inputs of the setup form, stay under 44 px tap height on phones. The label row widens the hit area but not to 44 px at 390 px width.
- Every navigation away from `/ui/` logs a browser console error `[object Event]` (the fleet SSE `EventSource` aborted, `net::ERR_ABORTED /ui/sse/fleet`). Older than this work and harmless.
- Routers added with `kcc router add` are not seen by a running `kcc serve` (404 on their pages) until it restarts. Older than this work; the log collector has the same limit (see "Known gaps").
- The Web Set-port outcome on the Entware SSH panel was empty in one review run although the port took effect (the probe and the enrolment used the new port). Not reproduced in a second run; recorded so a later review can look for it.

### Code quality

- `pub struct UnknownKey(pub String)` has a public field and echoes the input through `{0:?}` (`crates/kcc-app/src/mcp_settings/keys.rs:13`); the guidelines ask for private fields. It is `#[non_exhaustive]` and holds a key name, not a secret.
- Weak spots in the kcc-app suite for the MCP authorization code that the mutation run found (42 missed mutants, all judged): the getters `registered_at`, `last_grant_at`, `is_pre_registered` and `created_at`, `connections::{shown, redirect_host, redirect_hosts}`, the `Debug` output of `Grant` and `RegistrationLimiter`, the purge-persistence flags (`crates/kcc-app/src/mcp_auth/grants.rs:276`, `clients/store.rs:55`), and the boundaries at `pending.rs:227` (state of 512), `verify.rs:13,68` (16 KiB), `clients/redirect.rs:57` (scheme label characters) and `signing.rs:311` (the error kind of an unreadable key file). One test per rule would close them.
- The sandbox helper `temp_file` in `crates/kcc-ssh/src/command/script_tests.rs:71` is a test-only mutant miss. Harmless.
- Direct dependency edges were added on crates that were already locked, with no new package: `rustls` in kcc-app (normal) and `rcgen` in kcc-app and kcc-web (dev), `http 1.5.0` in kcc-mcp, `sha2` in kcc-domain, `kcc-ssh` in kcc-web and kcc. Harmless for the lock file; listed so nobody reads them as new supply chain.

### Process and tooling

- Mutation testing under `build.warnings = "deny"` and deny-all lints needs `CARGO_BUILD_WARNINGS=allow` and `--cap-lints true`, or every body replacement is "unviable". A `.cargo/mutants.toml` would make it routine (the flags are also noted under "Tests").
- The stale sentence in the "Upstream" section about the `ring` entry in kcc-app's `[package.metadata.cargo-machete] ignored` is removed: `crates/kcc-app/Cargo.toml:49-51` ignores only `humantime-serde`.

## Upstream (rmcp-server-kit)

- `[server] max_concurrent_requests` is unset by default (`docs/CONFIG.md`; `crates/kcc/src/server.rs:59-67` passes the table to the kit), and the kit logs that in-flight requests are unlimited. A default bound would cap held requests besides the per-router lease. Whether the kit should default it, or kcc should ship a value, is the maintainer's call.
- The kit's HTTP listener has no header read timeout, so a connection that sends a request line and then goes silent stays open for more than 70 seconds. It cannot be set from `crates/kcc/src/server.rs:59-67`.
- The kit logs a transport-level 403 (an MCP request refused before any tool runs) itself; it is not written to `audit.jsonl` (`crates/kcc-mcp/src/support/audit.rs`, module doc, audits tool-level refusals only).
- The kit inserts `Cache-Control` on every response or on none, so kcc turns it off to keep the immutable policy of hash-addressed assets (`crates/kcc-web/src/csp.rs`), and the kit's own routes (`/mcp`, health, version) go without it. A mode that sets the header only when the route has not set one would let kcc keep `no-store` on those routes (project overlay deviation 5).
- RUSTSEC-2026-0542 (`humantime`) and RUSTSEC-2026-0543 (`chrono`) are unmaintained notices, ignored in `deny.toml` and `.cargo/audit.toml` by owner decision on 2026-11-18 until 2027-02-18. kcc also uses them directly (kcc-app and kcc-web for humantime; kcc-telemetry for chrono), but rmcp-server-kit, rmcp and schemars also require them, so removing kcc's own use would not clear the notice. The fix is upstream (a release that stops depending on `chrono` and `humantime`), after which the ignore entries are removed.
- RUSTSEC-2023-0071 (`rsa` 0.9.10, Marvin attack) and RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5, timing variability) come only through `jsonwebtoken` 11.1.0 (`rust_crypto`), which rmcp-server-kit 3.21.1 pins for its `oauth` feature. Both are ignored in `deny.toml` and `.cargo/audit.toml` by owner decision on 2026-11-22 until 2027-02-18, because kcc and the kit only verify signatures with public keys and kcc signs its own tokens with Ed25519 through `ring`. When an rmcp-server-kit release moves to `jsonwebtoken` 12 (`rsa` 0.10, `crypto-bigint` >= 0.7.6), remove both ignore entries, the duplicate entries that name `jsonwebtoken` 11 in `deny.toml` `skip` and `clippy.toml` `allowed-duplicate-crates`, and their `cargo vet` exemptions.
- `docs/rust-guidelines/UPSTREAM.md` lists the guideline changes the owner still has to propose by hand.

## Known gaps

- `crates/kcc/src/server.rs:121-130`: on SIGTERM with nothing in flight, `kcc serve` exited about 4.4 s after it logged "jobs drained". Traced to the router log collectors: their waits between reads (the 5 s stream interval, the 30 s poll interval) could not be cancelled, and the collectors were stopped one after another, so the delay grew with the number of routers. The waits now end on cancellation and all collectors stop together (`crates/kcc-telemetry/src/logs/service.rs`, `runtime.rs`). Not re-measured on a `kcc serve` process; if a delay remains with `[logs]` disabled, its cause is elsewhere.
- The CLI has no SIGINT or SIGTERM handling during a safety bracket (`crates/kcc/src/cli/change.rs:228`). If the process is killed, the router's own timer restores the saved configuration; `kcc serve` and `kcc mcp stdio` do wait for their brackets, on SIGTERM and SIGINT as well (and `kcc mcp stdio` on stdin EOF).
- The Web standalone rollback is not mode-aware (`crates/kcc-web/src/config_page/safety.rs:133-170` and `with_timer` at `:194`): on a router in scheduled-reboot mode it refuses ("not armed") instead of rebooting like the CLI does.
- `crates/kcc-web/src/page_kit/facts.rs:14`: the Web facts cache holds a router's catalog for 600 s, so a firmware change is noticed up to ten minutes late.
- `crates/kcc-web/src/dns_vpn/dns_checks.rs:82` builds its change with a fixed `Risk::Write`; it is the only Web page that does not take its risk from the domain planner.
- The reboot, reset and mesh-restart actions (`crates/kcc-web/src/system_general.rs`, `net_mesh.rs`) ask for their confirmation only after the router context is read, because they plan first and let the shared submit step ask for the planned risk. A confirmation that does not depend on the plan (`Submission::confirming`) would ask before any router request.
- The wizard finish routes still have three entry handlers for the migration (`/commit`, `/rollback`, `/{way}` in `crates/kcc-web/src/migrate_wizard/routes.rs:52-57`) and one for presets (`/{way}`, `crates/kcc-web/src/presets_page/routes.rs:79-82`). Making them one changes edge behavior (the content type of commit, the order of dialogs, the order of the unknown-way 404), so it needs a decision.
- The firewall page reads rules as running-config text (`crates/kcc-domain/src/firewall/read.rs`, `firewall`), while the CLI, MCP and the planner's read-back use `configured_list` (`show rc` JSON, IPv4 only, the targeted list alone; a rule in another form is kept as `ListedRule::Unstructured`). Two readers of the same data remain; unifying them would change the CLI's request count.
- Firewall rule read-back is a presence check (`crates/kcc-domain/src/firewall/change/verify.rs`): when the target state already holds before the write, it cannot tell an applied write from an ignored one. Adding a rule equal to one already in the list passes even if the router ignored the line, and removing one of two equal rules fails on the remaining copy. Counting equal rules before and after would close it; the VPN client secret read-back has the same limit (left with the VPN client work).
- KeeneticOS 5.2.2 answers no password in `show rc user` (run-11 capture: five accounts, `tag` only), so a router account password write is proven by its `password` line in the running configuration alone. No capture holds a 5.2.2 running configuration: that the line is there, and changes with the password, has to be checked on a 5.2 router.
- The 5.2 catalog has no `show nvox status` and no `show ipv6 conntrack` (hidden reads of 5.1, not probed on 5.2), and the run-11 capture holds neither: the Phone lines page shows no service state on 5.2, and the IPv6 connection table is unchecked there.
- VPN server settings read-backs: the PPTP/L2TP server's `interface` and `pool-range`, every server's `dns-servers` and a pool set without a size have no captured shape.
- `kcc-capture` runs of the owner's routers were taken with `--no-config-download`, so the replay skips the checks of the running configuration text (firewall access lists, DHCP pool removal and placement), and a 5.2 capture is not compared with the 5.1.10 fixtures. A capture with the downloads, and a 5.2 fixture set, would cover them.
- Secret write read-back (`crates/kcc-app/src/workflow_credential.rs`) requires the stored `md5`/`ns3` payload of a router account, PPP or Wi-Fi password to change. That a real router stores the same payload again for the same password (so a same-value rewrite fails as unchanged) follows from the algorithms and the fake router, not from hardware.
- VPN credentials (`crates/kcc-domain/src/vpn_clients/secrets.rs`, `ConfigSecret`: L2TP/PPTP/SSTP passwords, IPsec and IKE keys, WireGuard obfuscation and preshared keys) are still read back for presence only, so an ignored write over a stored credential passes; `VerificationSpec::replaced` would cover them.
- The L2TP/IPsec gateway (`IpsecStatus.peer`, `crates/kcc-domain/src/vpn_clients.rs`) is shown in clear on the Web Connections tab and in `kcc vpn list --json`, while every MCP read and every raw read shows `<redacted>` under a text `peer`. If a real L2TP/IPsec gateway equals the L2TP server, the clear surfaces show a server the owner treats as a secret. No capture has the shape, so it is unverified on hardware; decide the masking once one does, and then pin the revealed `kcc_vpn_clients_read` masking with a test.
- `crates/kcc-domain/src/firewall/lists.rs:204-208` skips an interface binding whose direction is not `in` or `out`. The firmware only writes those two.
- The master key (`MasterKey::load_or_create`, `crates/kcc-app/src/secrets.rs:219`) is the plaintext root of trust: anyone who can read that file can open the state store. Podman's default file secret driver also keeps the deployed secrets unencrypted on the host (`deploy/podman/README.md`, Secrets). Wrapping the key with `systemd-creds` or a TPM is a possible future step.
- `ApplyNeeds::raw_restore` (`crates/kcc-domain/src/configuration/apply_needs.rs:13,27-31`, set by `restoring_raw`), the flag that adds `Destructive` for a raw restore, has no production caller yet; the Web raw restore holds `Destructive` through its own constant.
- One CLI refusal has no machine-readable handle: an absent firewall rule property prints a sentence with exit code 4 and no code (`crates/kcc/tests/cli_domain_writes/admin.rs:106` pins the exit code only).
- An MCP client that disconnects or cancels in the middle of a management change gets no reply for that call, but the bracket completes: rmcp 3.10 runs each request in its own detached task (`rmcp-3.10.0/src/service.rs:1629`, `tokio::spawn` at `:1352`) and kcc-mcp never reads the request's cancellation token, so nothing cancels the bracket and the disarm and its audit entries still happen (`an_mcp_bracket_outlives_a_disconnected_client` in `crates/kcc/tests/serve_bracket/disconnect.rs`). The kit's `[server] request_timeout` bounds only the time until the SSE reply starts (`rmcp-server-kit-3.21.1/src/transport.rs:2744-2751`), so it never cuts a running call: the reply arrives (`an_mcp_bracket_outlasting_the_request_timeout_answers`). Only a process exit can end the task early, and `kcc serve` and `kcc mcp stdio` wait for open brackets first (`crates/kcc/src/server.rs:123,159`).
- The adds of a static record, a domain list and a list entry, and the filter, TTL and intercept changes, have no read-back of their own: `crates/kcc-domain/src/dns/entries.rs` (`verify`) builds a `VerificationSpec` for the HTTPS, TLS and plain server adds, the plain server removal, the record, list entry and route removals and the route add, and `dns/rebind.rs` one for the `auto` and `strict` rebind protection; every other DNS change (those adds, the HTTPS and TLS server removals, the whole-list removal, a list's description, filter, TTL, intercept and the rebind protection's switch-off) is checked only by the presence or absence of its own row in the running configuration (`verification::complete`), which cannot tell an applied write from an ignored one when the row is already there. Fix: a `show rc ip host`, `show rc object-group` or `show rc dns-proxy` read-back for each, keyed like the removals.
- The migration run renews its recovery timer by itself outside the shared bracket (`crates/kcc-migrate/src/apply/execute.rs:140-160`): `SafetyNet::keep_alive` in router mode, a fresh `SafetyNet::arm` of the scheduled reboot in extender, access-point and repeater modes. This predates the bracket seam; `docs/ARCHITECTURE.md` does not mention it.
- The CLI prints the generic authentication headline, `cli-error-auth` ("Authentication failed. Check the login and the password file.", `crates/kcc-i18n/locales/en/cli.ftl:12`, chosen by `Exit::Auth` in `crates/kcc/src/cli/exit.rs:82`), with exit code 3 when it refuses a secret file that group or others can read, even on `router add`, before any router is contacted (reported by the final review). The second line has the correct chmod hint. Fix: a dedicated headline such as "A secret file is readable by other users".
- Wording of Web and CLI answers, reported by the final review and not all re-checked in a browser:
  - `audit-entry-pending` (`crates/kcc-i18n/locales/en/common.ftl:48`) says "Done. The audit log is busy; ..." and drops the "Not saved to the startup configuration: a reboot undoes it until you save." advice of `web-kit-done-unsaved` (`web.ftl:491`) when a management change is answered under a busy audit log.
  - The migration apply dialog, preview and running page (`web.ftl:1447,1479,1496`) say "fail-safe timer" on every router, although kcc arms a scheduled reboot on an extender; only the warning at `web.ftl:1348` says so.
  - `web-presets-applied` (`web.ftl:1858`) tells every role to "roll back", but a role without `Destructive` sees no Rollback button (`web-presets-rollback-forbidden`, `web.ftl:1866`, explains it elsewhere).
  - The log-sink secret refusal (`crates/kcc-telemetry/src/logs/sink.rs:238`) uses its own sentence, not the shared `errors-secret-file-permissions` (`crates/kcc-i18n/locales/en/errors.ftl:11`) that the TLS key and CLI inputs use.
  - A plan refusal banner reads "Result interface: invalid value." (`web-explorer-issue-value`, `web.ftl:444`) and keeps the English field name inside the Kazakh text.
  - Kazakh dates in wizard and preset reports were seen with the month as "M11"; the formatting code has not been located.
  - Audit entries for an interface going down carry the catalog path `interface up` with the field `no` (`web.interface_down`, `crates/kcc-web/src/net_interface_actions.rs:37`), which reads like the opposite action; a display label would help.
- A direct rollback POST from a role without `Destructive` answers a 403 page whose router selector says "No routers configured" (`web-fleet-empty`, `crates/kcc-i18n/locales/en/web.ftl:30`). The refusal and its audit entry are correct; the page context is not. Reported by the final review, not re-verified.
- At 390 px the section tab strips scroll sideways with no fade or other hint (`crates/kcc-web/assets/css/app.css:1357`, `.tabs__list`, and `:2125`, `.lan-views__list`), and the third tab can be cut in the middle of a glyph.
- The catalog generator mis-parses the `ip dhcp pool dns-server` synopsis (all of 4.3, 5.0 and 5.1 `ip.json`): the manual's `(config-dhcp-pool)> dns-server` prompt is appended to the grammar as a `Group` keyword and a trailing `dns-server` keyword, so the optional `address2` argument cannot be trusted for a CLI line. kcc therefore sends one DNS server per pool (`address1`) and refuses a second (`crates/kcc-domain/src/dhcp.rs`, `plan_pool`). Fix: drop the prompt words in `xtask/src/catalog_build.rs`, regenerate, and then allow `address2`.
- `kcc_dhcp_write` `op: pool` (MCP) has no `gateway` argument: `PoolConfig::new` advertises `begin` as the default router (`crates/kcc-mcp/src/domains/write/clients.rs:263`), the same harmful default the CLI no longer has, and a replace resets the lease and state. Fix: add `gateway` (required), `lease_seconds` and the replace guard to the tool schema.
- Some CLI refusals leave no audit entry: the `rci` batch read, `migrate inventory` and `migrate plan`, and `preset plan`, `preset source` and the preset management reads refuse before any entry is written. Failed and refused changes, MCP calls and Web actions are audited.
- A few CLI permission refusals name `-` instead of a router, where the refusal has no router to name: a CLI principal whose scope does not cover the request (`crates/kcc/src/cli/principal.rs:103,121`), a role grant above the CLI's own (`crates/kcc/src/cli/exit_from.rs:82`) and an account command (`crates/kcc/src/cli/accounts.rs:253`).
- The wizard retention sweep reads every run directory (`crates/kcc-web/src/wizard/retention.rs:90`), and the owner index is rebuilt from at most 4096 directories (`crates/kcc-web/src/wizard/index.rs:29`).
- A read-only client that is built while its router profile is replaced is not signed out. `RouterRegistry::transition` (`crates/kcc-app/src/registry.rs:357`) also has a window between its write and the write-back of the profile.
- Two processes that recover the same dead job at the same moment can race on the temporary file name of the atomic write (`crates/kcc-app/src/persist.rs`, `write_atomic`).
- The shared router log poller keeps the router context of the first viewer until the last viewer leaves, so a profile change is not seen by a log page that is already open. A user who holds only running explorer jobs can exceed the 32-slot cap of the Web job feed (`crates/kcc-web/src/system_pages/job_feed.rs:23`).
- Free-text host names are not pseudonymized (`[privacy] redact_clients_in_mcp`), and an IPv4-shaped word such as a version string in free text can be over-redacted.
- When the management phase of a migration moves a router defined in `kcc.toml` to another address, `kcc-migrate` collapses the refusal into a failed reconnect: the run waits 120 s and the router's own timer then restores the state, so the "set the url in `kcc.toml`" text reaches the operator only through the log. A preflight refusal before the management phase would say it at once. The Web UI maps every invalid-profile error to the URL message.
- `kcc mcp stdio` dies at once on SIGHUP (it has nothing to reload), and rmcp logs an ERROR for the reply it drops when a signal ends the session. Both are the library's behavior.
- Audit retention at rotation (`crates/kcc-app/src/audit/state.rs:158-174`, `prune_rotated`, called from the append at `:129`): an old rotated archive that cannot be opened, or whose last line does not verify, makes the append that triggers the rotation fail, and a failed append stops the writer (`crates/kcc-app/src/audit/writer.rs:126`). It behaved this way before the review. The test for an unreadable old archive runs with retention switched off (`crates/kcc-app/tests/audit_recovery.rs:124`), so the default 365-day path is not covered. Fix to consider: skip and log an unreadable archive, as the backups store does.
- `kcc audit verify` (`crates/kcc/src/cli/api_keys.rs:117`) on a log whose last line is torn, before any writer has started, prints that the log is intact and exits 0 without mentioning the torn bytes (`verify_chain` reads the unterminated line as is, `crates/kcc-app/src/audit/chain.rs:97`). The next writer start moves them aside and records a repair entry (`crates/kcc-app/src/audit/repair.rs`).
- The MCP domain write tools still dispatch on the operation string with a `_ =>` arm (`crates/kcc-mcp/src/domains/write/interfaces.rs:133,193` and the other files in that directory, for example `clients.rs:178,192`, `routing.rs:237`, `housekeeping.rs:84`). An unknown operation is refused first by `check_op`, so this is safe, but it is the string-matching pattern that was removed from the routes.
- `[logs]` collection does not pick up a router added at run time (`kcc router add` followed by the automatic or SIGHUP reload) until `kcc serve` restarts: the metrics exporter follows the reload, the log collector does not, because `Services::start_logs` (`crates/kcc/src/server_services.rs:96-117`) hands `LogService::start` a fixed router list at startup and the reload (`crates/kcc/src/server_reload.rs:101-112`) only updates the registry. `docs/CONFIG.md` names metrics only in its reload paragraph. Fix: let the collector follow reloads, or document it.
- Cosmetic Web findings, not re-checked in a browser on this tree: the explorer result toast overlaps the bottom of the JSON result, and "Command completed." shows both inline and as a toast; the dashboard Wi-Fi table breaks `WifiMaster0/AccessPoint0` in the middle of the word at 1280 px width; the audit `target` of a firewall rule description change on a deny rule reads `access-list permit` (the `rule` write descriptor, `crates/kcc-domain/src/firewall/descriptor.rs:15`), while the neighbouring entry says `access-list rule` (`crates/kcc-domain/src/firewall/change.rs:194`).
- Management detection treats the router as decided once any pinned address has an owner (`classify_direct`, `crates/kcc-domain/src/interfaces/management.rs:182-218`). When the pinned set mixes an owned IPv4 address with an IPv6 address that no interface `address` field holds, every other interface counts as not carrying kcc. When a PPPoE or L2TP connection owns the pinned address, its underlying port or VLAN ("connect via") also counts as not carrying kcc, so taking that port down is a plain write: `detect` (`:52-106`) follows bridge membership only (`:67-79`).
- The Web wizard and MCP finish of a run the router already restored now succeed with nothing sent, and the Web audit entry for that finish is an ordinary `done` that does not say nothing was sent (`crates/kcc-web/src/wizard/finish.rs:251-258`).
- A migration refused because kcc's own login would get a same-realm hash and no typed password (`ApplyError::PasswordRequired`, `crates/kcc-migrate/src/apply/preflight.rs:170`) does not name the reason on any surface, while `docs/MIGRATION.md:214-215` says it is refused with "router password required". The CLI prints "The request was rejected before anything was sent." and "Migration stopped. Review the result before choosing rollback." with exit 4 (`apply_failure` in `crates/kcc/src/cli/migrate_apply.rs`; `message_key` in `crates/kcc-migrate/src/apply/failure.rs`), the Web wizard says "An input is missing or does not match the plan." (`crates/kcc-web/src/wizard/run.rs:130`) and MCP answers `validation_failed` (`crates/kcc-mcp/src/migration_tools/apply.rs:74`). None says to type the password (`--user-password <login>=<file>`).
- A CLI change whose read-back fails is audited only as `cli.change` `failed` with the error kind, without the line that was sent: the workflow returns at the read-back before its own audit entry (`crates/kcc-app/src/workflow.rs:1058-1059`), and the CLI records only the attempt (`crates/kcc/src/cli/change.rs:254-260`).
- A migration apply refused before anything is sent can leave its job record `running`: the job hands the refusal to the CLI before its final record is written on a detached task (`crates/kcc-migrate/src/apply.rs:126-133`, `crates/kcc-app/src/jobs.rs:476-505`), the CLI exits at once, and the next `migrate apply` audits it as `job.recovered` `interrupted` (`crates/kcc-app/src/jobs.rs:512-543,595-616`). Harmless noise.
- A scheduled preset run treats every `ApplyError::Job` as "router busy" (`crates/kcc/src/server_schedules/preset/finish.rs:35`): `Applier::start` returns it for any job-runner refusal other than an id collision (`crates/kcc-migrate/src/apply.rs:168`), so the run is retried inside the busy window and recorded `router_busy`. Misleading but safe, since a failed start holds no fail-safe. Fix: give `ApplyError` a distinct busy variant, so that only a real busy is retried inside the busy window and any other job-start failure ends the run as `Failed job_start` (the code `finish.rs` already uses for other start failures) instead of being retried and recorded `router_busy`.
- A Web "Run now" on a router that is busy with another change is admitted ("started") and the run ends `Skipped router_busy`, shown under Last run and in the Telegram line. `ScheduleRefusal::Busy` (`crates/kcc-web/src/admin_scheduled.rs:158`) exists but nothing returns it: the engine has no non-taking probe of the router's lease or write-job slot, and probing with `workflow.reserve` would make a concurrent real change see busy. Fix: add a read-only "is the lease or job slot held" query to the engine and refuse with `Busy` before spawning.
- On the scheduled actions page the schedules table and the chats table scroll sideways inside `div.table-wrap` with no scroll cue, so State, Next run, Last run and the row actions are off-screen at 390 px until scrolled. At 1440 px the English schedules table wraps badly (`web:admin` split as `web:admi/n`, `fake-a` split, dates over three or four lines) and the Belarusian one needs sideways scrolling. Fix: a scroll cue and column sizing for the two tables.
- The run-now confirmation of a backup schedule says "Changes are applied on the router, not saved to the startup configuration: a reboot undoes them" (`web-admin-scheduled-run-text`, `crates/kcc-i18n/locales/*/web.ftl`), which does not apply to a backup. Fix: a backup-specific text.
- On the configuration page a backup made by a scheduled run is listed with Kind "Manual" and the raw reason `scheduled-<id>` (`crates/kcc/src/server_schedules/actions/backup.rs:23`). Fix: a kind or label that names the scheduled action.
- The CLI test message (`cli-notify-test-text`, `crates/kcc-i18n/locales/en/cli.ftl:175`) has no `[kcc]` prefix, while the Web one (`notify-test`, `common.ftl:67`) has. Fix: one shared text.
- The "back online after N min offline" message (`notify-router-up`, `crates/kcc-i18n/locales/en/common.ftl:53`) counts from the first failed poll to detection, so it includes the polling backoff (a manual run said "4 min" for a 2 min 42 s outage). Fix, low priority: say "since <time>" like the offline message, or count from the last good poll.
- Every line of a policy or preset schedule ends with "Applied on the router, not saved to startup: a reboot undoes it." (`crates/kcc/src/server_schedules/lines.rs:150-153`), including skipped, paused, missed and interrupted lines where nothing was changed (for example "skipped: router busy. Applied on the router, not saved to startup; ..."). Misleading copy only. Fix: append the sentence only to lines of runs that changed the router.
- The Telegram bot URL is built in a `Zeroizing` buffer (`crates/kcc-telemetry/src/notify/bot.rs:195-212`), but that wipes only kcc's own copy: the built request keeps the token in an ordinary URL until it is dropped. Memory hygiene only; no leak path was found.
- `RunLedger::finish` (`crates/kcc-app/src/schedules/ledger.rs:229-243`) finds a run by `(id, started_at)` in whole seconds, so two run-nows of one schedule admitted in the same second can record their outcomes on each other's record. History only. Fix: key the record by the run's own id.
- Shutdown while a scheduled preset holds the lease for an armed fail-safe timer (the preparation hold or the finish-failure wait): the process exits after the bracket grace plus the job drain, and the lease, a per-process state lock, is free while the router's timer may still run. A writer started right after a restart can take the router and have its unsaved change rolled back by the timer. Fix: persist "armed until T" with the interrupted-job record and refuse writes to that router until T.
- A Web or MCP "cancel job" on a job that holds the lease for an armed preparation failure is accepted and does nothing for up to `safety_seconds + 1` seconds (`Unprepared::hold`, `crates/kcc-migrate/src/apply/unprepared.rs:65-70`), with no explanation shown. Also, `Applier::prepare` (`crates/kcc-migrate/src/apply.rs:177-183`) silently drops a kept lease if a caller sets `ApplyOptions::hold_armed_failure` with it; a doc line or a debug assertion would make that explicit.
- The `Risk::Management` branch of the scheduled policy switch (`crates/kcc/src/server_schedules/actions/policy.rs:94`) maps a failure with a possibly armed timer to a plain `failed` and frees the lease. Unreachable today, since policy plans are `Risk::Write`. If a catalog ever marks `ip hotspot host` or `known host` as management, hold the lease for the management interval like the preset path, or refuse that branch for scheduled runs.

- `kcc_components_read` op `list` answers a real-size list (about a hundred components with 13-language texts, about 2 KB each) in pages at the default MCP result cap: the first result keeps the components that fit and names `next_cursor`. The paging ran against the fake router with rows of the real size, not against a router.
- `kcc_clients_write` answered `{"error":"internal"}` when `read_client` failed with `UnreadableAnswer`; `WorkflowError::from` should map it to `UnexpectedBody`.
- `crates/kcc-migrate/src/inventory.rs` reads `components list` through `optional_show` (a `GET`, then a `POST {}`), so on 5.1.10 it gets the first continued answer `{"continued":true}` and `available_components` is empty; `crates/kcc/tests/live_entware/probe.rs` records `show components list`, which 5.1.10 answers not-found. Both should read through `kcc_domain::components::read_components`.
- Management detection counts a real hotspot row as evidence: a bridge whose hotspot rows do not include kcc's address reads as not carrying kcc, so when kcc reaches a router through a bridge without appearing in its hotspot table, a change that can cut kcc off runs without the management fail-safe timer.
- The Web USB table's Device cell is empty on real devices: the router reports no vendor or product (`subsystem` could be shown).
- Real-shape reads that stay unverified until something stages them: the `queued` flag of `components list`, and anything the capture shows only as an empty object (`show upnp redirect` with no mapping, `show mws member` without extenders).
- Fragments rendered with a bare `fragment_shell` (the preset report downloads, the reveal dialog's title) name a router by its ID, not its display name, and the CLI's Fluent messages (`cli.ftl`, `$router`) keep the ID; the role-scope help (`web-admin-role-scope-help`, `web-admin-error-scope`) says "router names" while scopes match router IDs.
- The capture's anonymizer has accepted residuals: a learned value written JSON-escaped (`\uXXXX`), in NFD or full-width form, with zero-width characters, split over a line break or base64-encoded is neither rewritten nor found by the self-check, and a 4 or 5 character value glued to a word in another case is neither. Read a capture before you share it.
- System options unit (B5): five files that were over 300 lines before it grew by its registration edits and stay over: `crates/kcc-domain/src/interfaces.rs` 402 -> 432, `crates/kcc-domain/src/system.rs` 431 -> 438, `crates/kcc-testkit/src/cli_engine/rules.rs` 304 -> 308, `crates/kcc-web/src/net_pages.rs` 304 -> 308 and `crates/kcc-i18n/src/bundle.rs` 428 -> 431. Splitting them is a follow-up.
- A role with `RawRci` and `Write` can bind a `Reboot` handler through the raw path (`kcc_rci_execute`, `kcc rci post`): the catalog classes `system button ... do <handler>` as Write, so the destructive floor of the curated `system button` commands does not cover it. The same on the base; a follow-up (a catalog or raw-path rule).
- The unbounded numbers of the system options (`lockout threshold public 1`, `sweep threshold 1`, `system zram 2147483647`) have no floor or ceiling of kcc's own, unlike `ip conntrack max-entries` (4,096 floor). A follow-up.

## Open questions for the maintainer

- The migration source router has no marker of its own. Every live suite now requires a `test_device = true` profile for the router it writes to, but marking the migration source that way would wrongly admit it to the write suites; a read-only marker is undecided. The migration probe also writes after its rollback under its own timer, because running it before would trip the workflow's conflict check.
- `cargo xtask lint-completeness` runs `rustup run stable clippy-driver` (`xtask/src/lint_completeness.rs`); using the active toolchain's driver instead is an owner call.
- Some wordings in the `kk`, `be` and `de` locales need a native speaker (for example the German "Audit-Schreiber" and "Bindung an ... fehlgeschlagen", and the Kazakh and Belarusian words for the stdio role, "bind", "initial configuration" and the UTF-8 messages), and so do the KiB abbreviations in `ru`, `uk` and `be`. Clap's own argument errors and the messages `main` prints before a locale exists stay English. The strings added since 1.0.0 in `ru`, `uk`, `de`, `be` and `kk` (page failure messages, the router name, password confirmation, mesh columns, VPN pool rows, the connection note, the segments note) are machine-drafted and wait for the same review.

## Decisions kept on purpose

- The session keepalive was removed. It was code in `crates/kcc-rci/src/session.rs` meant to send a periodic request so an idle router session would not expire, but nothing ever started it. If a long-lived server needs idle sessions kept open, it has to be rebuilt and wired in.
- The Argon2 budget for the ndw4 sign-in math is fixed at one derivation at a time (`crates/kcc-rci/src/ndw4_keys.rs:17`); the setter for it was removed because nothing called it. A fleet that signs in to many routers at once therefore derives their keys one after another.
- Two small helpers were not replaced by crates: the edit-distance function (`damerau_levenshtein` in `crates/kcc-catalog/src/validate/suggest.rs:36`, instead of `strsim`) and the router network check (`AllowedNetwork` in `crates/kcc-rci/src/outbound.rs:38`, instead of `ipnet`). Both are short, tested and need no new dependency.
- An interactive apply (Web wizard, MCP, CLI) frees the router's lease as soon as its preparation fails, also when the fail-safe timer may still be armed (`ArmUnconfirmed`, or `FinishFailed` before any line was sent). The operator is told that the timer may be armed, and a retry or kcc's own fail-safe steps need the lease; a CLI process frees it when it exits anyway. Only a scheduled preset, which nobody watches, keeps the lease until the timer has run out (`ApplyOptions::hold_armed_failure`, set in `crates/kcc/src/server_schedules/preset/finish.rs`).
- Two glob matchers with different semantics exist, and neither is shared: `crates/kcc-migrate/src/rules.rs:822-860` (rule globs: case-sensitive, a segment may end in `*`) and `crates/kcc-migrate/src/presets/glob.rs:4-52` (preset group patterns: case-insensitive, a segment may have a `*` in the middle, plus a catalog-path matcher). Merging them would change what existing rules and presets match.

## Cleanup

- `crates/kcc-web/src/secret_pages/dialog.rs:177` (`SecretDialog`) stays a second dialog engine: its typed-twice password pair has its own markup (autocapitalize, rules on both fields, help under the first only, ids `secret-new` and `secret-repeat`) that the shared form engine's secret kind does not reproduce byte for byte.
- `crates/kcc-web/src/routing_page/route_remove.rs:206` runs through `Action::run_planned` outside the shared submit step, because the route-wipe guard needs reads and an extra audit entry after the run.
- `crates/kcc-app/src/workflow.rs` is still about 1750 lines. It should split by responsibility (leases, receipts, batch, replay).
- Five tables are still hand-written instead of using `kit_table.html`: `partials/migrate_mapping.html`, `partials/presets_macros.html`, `partials/migrate_review.html`, `partials/presets_review.html` (rename grids and review grids with checkboxes and radios) and `pages/config_diff.html` (side-by-side diff). A form-control cell kind and a multi-body view would let them join; each serves only one or two pages.
- The Web consolidation saved less than the line count suggests: the two wizards' directories shrank by about 2600 lines, but `crates/kcc-web/src/wizard/` holds almost all of them. The real net saving is about 26 lines of Rust and three templates; the rest is moved code. The converted pages' Rust also grew while their templates shrank, because the markup moved into typed builders.
- `crates/kcc-web/src/migrate_wizard/maps.rs` is at about 230 pure lines, under the ceiling but close to it.
- `crates/kcc-web/src/brackets.rs:135` maps an aborted, unheld request to 503. The client has gone, so nobody can observe it.
- The evidence log of the preset-port fix has no separate "before" line for its second mutation check (`.omo/evidence/task-138-keenetic-control-center.log:19`). Cosmetic.
- `crates/kcc-web/src/page_kit/change.rs`, `crates/kcc/src/cli/context.rs` and `crates/kcc/src/cli/persist.rs` are over the file-size ceiling.
- The ordered line diff exists twice: `crates/kcc/src/cli/line_diff.rs` and the diff of the Web configuration page (`crates/kcc-web/src/config_page/diff.rs`). kcc-web's route permission table (`crates/kcc-web/src/authz.rs`) is likewise separate from the CLI's.
- `crates/kcc-web/src/admin_shared.rs:93` (`lock`) and the inline attachment of the audit export were left as they were.
- The shutdown order of `kcc serve` (logs before the serve result) and the abort of the update task have no behavioral test, and the preset reveal path has no regression test for a read that fails after the list succeeded. The MCP bracket test would still pass against a scratch `kcc serve` that ignores open brackets; the Web one would not.
- Tests that assert the absence of a command through `RequestRecord::command()` see only the last line of a batch (`commands()` lists all), and the trace capture of the tests does not see events from `spawn_blocking`.
- In the e2e scripts each step runs in a subshell, so a step cannot set variables for later steps; the servers start from top-level `launch_*` functions.
- The process-spawn lint lives in the root `clippy.toml` and is carried by item-level expectations: 2 in the `kcc` test support, 8 in `xtask` and 10 in the tests of other crates.
- `xtask/` is a separate workspace, outside `cargo fmt --all`; `cd xtask && cargo +nightly-2026-11-22 fmt -- --check` fails in `xtask/src/seccomp.rs` and `seccomp_groups.rs`, and no CI job checks it.
- Twelve readers marked `// cancel-safe:` await a generic blocking runner whose comment says `// NOT cancel-safe: dropped, ... still runs to its end`, written for the runner's writing callers: `crates/kcc-web/src/config_page/store.rs` `list` and `read` (`blocking`), `crates/kcc-web/src/wizard/store.rs` `load`, `open` and `kept` and `crates/kcc-web/src/wizard/retention.rs` `idle` (`run`), `crates/kcc-web/src/presets_page/saved.rs` `list`, `get` and `load_for_apply` (`on_store`), `crates/kcc-mcp/src/preset_tools/manage.rs` `list` (`stored`), and `crates/kcc-web/src/presets_page/landing.rs` `copy_page` and `preset_page` (`wizard::retention::sweep`). The readers are right for their read-only work, so caller and callee disagree only on paper. Fix: state each runner's contract as depending on the work it is given.
- `xtask/` has no deny configuration of its own, so the CI step `cargo deny --manifest-path xtask/Cargo.toml check` was reported to pass with warnings about unmatched skips and unused licenses (not re-run). Fix: an `xtask`-specific config, or prune the skips.
- `crates/kcc-web/src/page_kit/family.rs` still exists: only the confirmation half was merged into `confirm`, and `Family` is now only the wording of a page family, used by many Web modules. Cosmetic.
- Module-level `#![expect(...)]` blankets remain in production code, each with a code-level reason, but the house rule is an expectation on the narrowest item: `crates/kcc-app/src/backups.rs:2`, `crates/kcc/src/server.rs:2` and the files split from it (`server_web.rs`, `server_services.rs`, `server_metrics.rs`, `server_reload.rs`), and `crates/kcc-telemetry/src/metrics/system.rs:2`.
- Timestamps taken straight from the clock (`SystemTime::now()`) stay outside the injectable clock in `crates/kcc-migrate/src/apply/agreements.rs:67`, `crates/kcc-migrate/src/apply.rs:142`, `crates/kcc-mcp/src/support/audit.rs:108`, `crates/kcc-mcp/src/preset_tools/capture.rs:197`, `crates/kcc-app/src/poller.rs:431`, `crates/kcc-app/src/workflow.rs:1591`, `crates/kcc-app/src/notify_store/token.rs:147` and `crates/kcc-telemetry/src/logs/service.rs:309`. The file-name nonces in `crates/kcc-app/src/persist.rs:377` and `crates/kcc-mcp/src/preset_tools/state.rs:79` are not timestamps and are left alone.

## Tests

- The golden-page harness does not cover everything. On the KN-1811 fake, created PPPoE and PPTP connections are not listed back, so its `internet/password` and `vpn/credential` submits answer 404. Later steps of the migration wizard and preset runs, SSE streams, raw restore and one-time API keys are not captured. The harness was also reported not to normalize the stylesheet asset hash and its `integrity=` value, so a comment-only edit of `app.css` changes every page snapshot; normalizing them would keep the stylesheet snapshot as the single witness.
- One test still waits in real time: `crates/kcc/tests/metrics_serve/runtime.rs:248` polls a real `kcc serve` process every 500 ms until the 15 s session gauge has been sampled. The sampling cadence is the behavior under test and the process cannot run on a paused clock; a hook that makes the sample observable would remove the loop.
- Audit receipt and writer paths no test pins: `Pending::is_pending` and `AuditReceipt::is_pending` (`crates/kcc-app/src/audit/receipt.rs:77,163`: a receipt must stop reporting pending once its entry is written; only the still-queued state is asserted), `Pending::wait_until` (`receipt.rs:101`: queued, then written before the deadline, on a paused clock), a `verify_chain` fixture with only a sequence gap (`crates/kcc-app/src/audit/chain.rs:60`: tamper `seq` and recompute the hash), and the rotation boundary at exactly `rotate_bytes` (`crates/kcc-app/src/audit/state.rs:127`).
- `kcc clients wake` against the fake router fails with an RCI error; the fake's limitation has not been looked into.
- `cargo xtask` finds the repository root at compile time (`env!("CARGO_MANIFEST_DIR")`, `default_root` in `xtask/src/main.rs:229`), so when two checkouts share one `CARGO_TARGET_DIR` the second reuses the first's binary and checks the first tree. Fix: resolve the root at run time (`cargo locate-project --workspace` or the current directory). Developer tooling only.
- Two behaviours of the audit writer are not pinned by a test: what `stop` cleans up after a fatal append error (the slots, the drain waiters, the log line; `crates/kcc-app/src/audit/writer.rs:126-139`), and the exact rotation boundary (the size comparison at `crates/kcc-app/src/audit/state.rs:127` is `>`, so a write that lands exactly on `rotate_bytes` stays in the file; nothing fails if it becomes `>=`, because the tests rotate at 1 byte).
- The `kcc-fake-router` binary has no `show running-config` fixture and no secrets, so secret masking cannot be exercised with the binary alone; a scratch harness around `kcc_testkit::FakeRouter` was needed.
- No Web, MCP or CLI test exercises an interface change when kcc cannot tell which interface carries its connection end to end (the Web dialog, MCP `confirm_required`, the CLI's `--yes`): the surface fixtures use the test kit's `reached_directly()`, and only the kcc-domain tests (`crates/kcc-domain/tests/management_detect.rs:169`, `crates/kcc-domain/tests/interfaces.rs:109`) pin the new risk. It was checked by hand.
- No test renders the "job failed" Telegram message (`crates/kcc/src/server_notify/failed_jobs.rs:100-105`, `render::job_failed`) or the "audit writer stopped" message (`crates/kcc/src/server_notify/audits.rs:155-156`, `writer_stopped`). Fix: one rendered-text assertion for each.
- No test renders a Telegram message in a non-English locale; locale coverage is key parity only (`cargo xtask i18n-check`). Fix: render one message per locale and assert the text.
- No test covers `include_client_details = on` in the messages (the client name and MAC shown in the new-device and related lines); only the stored flag is tested (`crates/kcc-app/tests/notify_store.rs`, `crates/kcc-web/tests/admin_notify/changes.rs`). "Never an IP" holds by construction.
- The preset run's "not saved" sentence is proven only through the shared render path of `crates/kcc/src/server_schedules/lines.rs`; the `PresetApplied` line (`crates/kcc/src/server_schedules/preset/tests/apply.rs:70`) has no rendered-text assertion.
- The seccomp traces carry syscall names only, so they cannot show that no time zone file is read; the claim "no system time zone is read" rests on the `jiff` feature set (bundled database) and the clippy bans on the system-zone calls (`clippy.toml`). Fix: trace `openat` in the container e2e and fail on `zoneinfo|localtime`.
- `WeeklyTime::hour`, `minute`, `next_slot_unix` and the out-of-range branch of `format_local` (`crates/kcc-app/src/schedules/time.rs:230,237,279,319`) have no kcc-app unit test; kcc's `server_schedules::slots` tests pin `next_slot_unix`. Missing too: a notifier test for a router announced offline, then muted, then answering while muted (`crates/kcc/src/server_notify/health.rs:82`), and one that reaches the 1024-account cap of the lockout memory (`crates/kcc/src/server_notify/memory.rs:32`).
- The `armed` tests of the scheduled preset (`crates/kcc/src/server_schedules/preset/tests/armed.rs`) take the held interval from the wait itself, so only the kcc-migrate `apply_armed` test pins `safety_seconds + 1`. Asserting it there too would pin it at the scheduler level.
- `cargo mutants` on a crate with `unused = deny` marks body-replacement mutants "unviable" unless run with `RUSTFLAGS=--cap-lints=warn CARGO_BUILD_WARNINGS=allow`. A `.cargo/mutants.toml` carrying those settings would make mutation runs routine.

## CI and test infrastructure follow-ups

- `Applier::start`'s `done` receiver resolves before the job has ended and freed the router's write slot (`crates/kcc-migrate/src/apply.rs:101-160`, `crates/kcc-app/src/jobs.rs`), so a caller that starts another write job on the same router straight after the verdict can be refused as busy. The MCP apply tools and one migrate test now wait for `JobRunner::ended`; the Web wizard (`crates/kcc-web/src/wizard/launch.rs`) probably has the same window (not tested). Fix it once in the engine by letting `done` resolve after the job ended.
- Paused-clock tests that still reach their fakes over loopback TCP may be flaky on macOS: the fake Loki, Elasticsearch and silent-sink listeners and the sink clients in `crates/kcc-telemetry/tests/logs.rs`, `logs/collection.rs`, `logs/bounds.rs` and `logs/pipeline.rs`. The router side is already on the Unix-socket seam; the sink legs need the same hook on `crates/kcc-telemetry/src/logs/sink_http.rs` and a `serve_local` for `fake_loki` and `fake_elasticsearch`.
- The Windows CI leg depends on `.github/scripts/deelevate.ps1` (launcher method `filtered`: a restricted token whose elevated groups are deny-only). The runner token is elevated by default and kcc refuses an elevated token by design, so the launcher fails the step if the child is still elevated. If GitHub changes the image's token, the launcher's `-Method` probe in `.github/workflows/probe.yml` (`token_probe`) shows which methods still work.
- Two SIGHUP-reload tests are unix-only (`crates/kcc/tests/metrics_serve/runtime.rs`, `crates/kcc/tests/serve_refresh.rs`): Windows has no SIGHUP, so reload-on-signal is untested there.
- Windows tests that read the platform state directory set `LOCALAPPDATA` and `APPDATA` in four spawn helpers. A new spawn helper that clears the environment must do the same, and keep `SystemRoot`.
- `cargo machete` from the repository root (a G1 command) exits 1 on `spikes/lint-macros/Cargo.toml` (`rmcp-macros` and `tokio` unused); `cargo machete crates xtask` is clean.
- `crates/kcc/src/server_listeners/tests/fixture.rs` `free_port()` binds port 0 and drops the listener, so a parallel test can take the port before the supervisor binds it (`Bind { AddrInUse }` once on CI in `a_mixed_save_tightens_an_open_session`). The dedicated-listener tests should hold the listener or retry the bind.
- With a TRACE subscriber `hyper_util` logs the router's socket address under its own target; `kcc_rci=debug` does not enable it, a bare `debug` filter would.

## Notifications and scheduled actions: not in v1

- Quiet hours.
- Per-user subscriptions.
- Channels other than Telegram.
- Clearing a client's policy on a schedule.
- Scheduled access permit or deny (routers schedule it themselves).
- Mirror-mode and management-line presets on a schedule.
- The metadata-address check for log sinks (`kcc_rci::outbound::never_admitted` is applied to Telegram only).
- A reboot sent by another process (the CLI, `kcc scheduled run-now` from the CLI included) does not mute down/up messages, and a CLI run-now sends no Telegram outcome.
- A server starting while a CLI run-now is in progress reports that run once as interrupted (the run ledger still records its true outcome).
- Whether Telegram's 4096 limit counts characters or UTF-16 units (kcc keeps both within it).
- Router audit events from other processes (a CLI change) are not notified.
- The public-CA TLS path to Telegram is exercised only by the owner-run live suite.
- A router in `ScheduledReboot` safety mode mutes its down alerts for 15 minutes after any bracket step.
- KeenDNS access mode, outcome words: the outcome `unchanged` ("kcc did not change the entry") is also what the change reports when kcc did apply its first line and somebody else then put the entry back as it was. The fake router answers a foreign delete of an entry that carried `security-level public` with the entry back, public and without `auth` (outcome `not ours`); what a real router does with a missing entry is unverified.

## Speed limits and segment options (unverified on hardware)

- The removal of a client's speed limit is read back from the whole `ip` node of `show rc`
  (member `traffic-shape/host`), and it verifies the row gone whatever the router leaves of
  that node. Proven against the fake router: the `ip` node without `traffic-shape` (what the
  fake answers once the sole row is gone), an empty `traffic-shape` node, an empty list, a list
  of other clients' rows and only the unregistered limit all verify the removal, and it fails
  while the row is listed, alone or beside another client's. NOT proven on hardware: what a real
  KN-1811 answers after its last row goes (the whole-node request is made so that the router
  answers its real content and not an empty skeleton of the asked path; an empty `host` object
  where a list was, or one remaining row written as an object and not as a one-element list, is
  not accepted and would read as not applied). The other removals (the unregistered limit, a
  segment's limit, the PPPoE pass-through, an IPv6 subnet, an IGMP role, the multicast DNS
  switches, a content filter) are verified in the running configuration text only, which does
  not depend on what `show rc` answers for the emptied node, and the last item of each passes
  against the fake.
- The router may resolve an interface name in another letter case: kcc therefore refuses every
  setting that names a segment (a limit, an IGMP role, a pass-through pair, an IPv6 subnet's
  segment, a content filter) unless `show interface` lists that name in exactly that spelling (a
  row's `id`, or the number a port row is keyed by, which is sent as the `id`).
  Whether a router would have accepted the other spelling, and whether a line naming an
  unlisted interface creates a context or fails, is not captured. The catalog types
  `pppoe pass through <wan> <lan>` as two interfaces and does not say which side is the WAN, so
  a swapped pair is not refused; only the same interface twice is.
- The shapes of the `asymmetric` and `schedule` members of a limit, `ip traffic-shape
  unknown-host.rate`, `igmp-proxy.fast-leave` and `igmp-proxy.force`, `mdns.reflector.enforce`,
  the single `pppoe.pass.through` pair, `ipv6.subnet.<name>.prefix.delegate` and the interface
  rows of `dns-proxy.filter.assign.interface.*` are taken from the catalog's argument names, not
  from a capture (the owner's router sets none of them); the lines kcc sends for them are
  verified in the running configuration, whose spelling is the catalog's.
- `no ip traffic-shape unknown-host rate` (the manual's no form) and `no pppoe pass through`
  (which names neither interface) are sent as the manual gives them; the router's behaviour for
  them, and whether a second `pppoe pass through` replaces the first, is not captured.
- The catalog types the addresses of `ipv6 subnet dns-server` as the keyword `IPv6-address` and has
  no member for its `disable` form, so kcc cannot set the IPv6 name servers a subnet announces;
  the catalog data needs a correction before it can.
- A segment's speed limit is accepted only for a bridge (the router's own segment page and the
  capture put it on bridges); a limit left on a port or another interface is shown and can be
  removed, as a management change, because kcc cannot place a port in the bridge that carries its
  connection (a real router's bridges list VLAN interfaces, never ports). On a bridge it is
  classed management when the bridge carries kcc's own connection (or the router cannot say):
  a very low limit on that segment can still stall kcc.
- Setting the limit of every unregistered client is a management change (a confirmation and the
  router's recovery timer) because it is not known whether that limit also shapes the router's
  own traffic: the timer rolls a limit that locks kcc out back. A hardware read can settle it,
  after which the class can be relaxed; removing it stays an ordinary write.
- The addition of an IPv6 subnet (built, then bound, removed again on failure) is proven against
  the fake router with each line refused in turn and with somebody else acting at every request
  of the addition; what a real router leaves after a refused `ipv6 subnet <name> mode` or `bind`
  line, and whether it creates the context implicitly, is not captured. A subnet that was there
  before the call is never removed by it. The removal runs only for a subnet that the router
  lists still holding the mode, prefix length, delegation and number the addition set, not
  bound before the addition sent its bind and bound to no segment but its own (so a router that
  reports another spelling of one of them leaves kcc's own subnet in place as "not the one that
  was built", never removes a foreign one), and
  kcc takes the router's state before it reads the subnets, so a change made after that is
  refused by the removal's own conflict check; a build refused before it sent anything
  (a conflict, a permission, a backup) removes nothing, and a router that cannot be read after
  the failure gets no removal. A subnet somebody else made that holds exactly what the addition
  set cannot be told from the addition's, and a member the addition did not set is not
  compared. Two windows stay open because RCI has no create-if-absent and no conditional
  delete: a subnet somebody else creates under the name between the build's own conflict check
  and the router running the build is overwritten by it, and when a line is then refused it is
  removed with the subnet kcc built unless it holds another value (a bind to another segment,
  for one); a change that lands while `no ipv6 subnet <name>` is on its way is removed with the
  subnet.
- A set is read back as the complete line it planned (a longer configured line of the same item
  must be gone) and with the other rows of its family still configured. Whether a second `ip
  traffic-shape host <mac>` line replaces the row (assumed) or adds a second is not captured:
  on a router that adds a second row the read-back of the shorter line fails and says so.
  The content-filter assignment (`dns-proxy filter assign`) is read back as its own line only: its
  planner reads no configuration, so the assignments of the other interfaces are not read back
  beside it.
- The migration holds an `ipv6 subnet ... bind` and a `pppoe pass through` that name an interface
  the target lacks; whether the target's `show interface` lists the base ports of a factory
  router the pass-through names is not captured.
- The mutation proof of the migration rule that holds the speed limit of a client neither the
  target nor the source registers rests on the target's `known host` lines; a router that keeps
  a client only in `ip hotspot host` lines reads as lacking it.
- Adding a Wi-Fi network sends the group, name, password, security, segment and bands as one change, reads it back, then sends `enable` as a second change, and sends `no mws wlan <id>` when either fails; it assumes the router runs the lines of a batch after a refused one (the repo's batch contract, the fake does) and that the removal of a half-made group succeeds. Unverified on hardware: what a real router does with a refused `wpa psk` in a batch, that it accepts 8 to 63 printable ASCII characters or 64 hexadecimal digits for `wpa psk` as the manual says, that it keeps a name unique among its networks, whether it folds the case or the leading zeros of a network id, and that the Wi-Fi system component is named `mws` in `components list` on every model that has it (a migration waits for it). A removal after a failure is a plain write: it is not a management change, because the group is new and nothing but kcc's own request has bound it. The removal runs only for a network that holds the name, segment and security the addition set (a foreign network of that id with other values is left alone, a router that cannot be read gets no removal), and kcc takes the router's state before it reads the networks, so a change made after that is refused by the removal's own conflict check; a foreign network that holds exactly those values, or an empty group, cannot be told from ours, and an edit of an option the addition did not set is not noticed, and is removed with the network only when it lands in the one request between the build's last refresh and the enabling's conflict check (earlier it is adopted and kept, later the add ends complete). A foreign edit of the name, security or segment that lands during the build's own read-backs ends `NotOurs` with the network ENABLED (kcc's `enable` is sent before its read-back can see the edit; a check of the build's specs just before the `enable` line would leave it disabled: follow-up); a foreign replacement of the password is not noticed (only that one is stored); the enabling downloads the running configuration once per read-back (7 times instead of once, time on a large configuration not measured); the domain message `domains-wifi-network-not-ours-enabled` has no Web, CLI or MCP test of its own (the surfaces share the generic left-over path). The enabling is read back against everything the build set (name, segment, security, bands, a stored password), so a network somebody else deleted after the build (the enabling line re-creates a bare enabled group on the fake; whether a real router does is UNVERIFIED) is removed again, and one somebody else edited is left alone as `NotOurs`, enabled by kcc's own line. Three windows stay open because RCI has no create-if-absent and no conditional delete: a network somebody else creates under the id between the build's own conflict check and the router running the build is overwritten by it and removed with it when a line is refused; a change that lands while `no mws wlan <id>` is on its way is removed with the network; a change that lands after the read-back of a line of the enabling is not noticed. A change set whose connection dropped cannot read or remove afterwards (the client refuses every later request, and `ChangeSet::reconnect` needs the router's URL and credentials and the `Migrate` permission, which a domain change does not hold): the half-built network stays and the outcome says to look at the router. A new group is assumed to stay disabled until `enable` (the manual of `mws wlan enable` states no default); the outcome texts "kcc did not send the command that enables it" rest on that (they say somebody else may have enabled it). The migration rule that holds a `mws wlan` group until the target has the Wi-Fi system component uses the engine's install consent (not "includable by number"); the CLI has no consent option for a component, as for the WireGuard rule before it. The component name `mws` is confirmed by the run-9 capture of one KN-1811 only: one read-only `components list` on a test router would settle it (UNVERIFIED).

## Telephony (unverified on hardware)

- The owner's KN-1811 on 5.1.10 answers `show rc nvox` and `show nvox status|info|fxs|fxs-ports|
  cadences|license`; those are decoded from the real shape. Its call history, phone book, handset
  list and line registrations hold numbers and accounts and were not captured, so their shapes
  are assumed and read as rows of text members; the decoder keeps at most 16 scalar members of at
  most 128 characters for a row and a page holds at most 100 rows.
- Unverified: (1) that a SIP line is not active while its `disable` line is present, so a line
  built disabled does not register before it is complete; (2) that `no nvox sip <id> disable`
  enables it; (3) that the router honours `count` and `offset` on `show nvox call-history` and
  `phonebook` (they are catalog arguments, and kcc cuts the answer to the page again); (4) that
  creating a SIP line that exists enters it (the compensation's ownership check compares only the
  name, account, domain, proxy and transport, because the router prints defaults of its own on a
  line it has just made); (5) that a change of a SIP line needs no restart; (6) the unit of the
  timers (the catalog types them as integers with no bounds, kcc bounds them to 3,600,000);
  (7) that the DECT PIN is a management change only because the catalog classes it so.
- The catalog's router-only commands (`nvox dect ...`, `nvox fxs port ...`, `nvox sip melody`)
  carry no `no` form, so a switch among them is shown and cannot be changed, and an option among
  them can be set and not returned to its default.
- Not offered: handset registration, paging and deletion, the phone book's import and delete, the
  phone ports' `serial` and the DECT base's `serial`, a ring cadence of seven numbers
  (`nvox phone cadence`), a SIP line's incoming and outgoing handset masks (the catalog types the
  handset as `1`, `2` or text) and `forward-if-busy` (the catalog's synopsis has no number), the
  four `nvox sip-common qos` commands (the manual's synopsis names no parent form), and the call
  history's `delete-call`, `dump` and `filter`.
- Incoming call filter (KeeneticOS 5.2.2), unverified on hardware: the owner's router holds no call
  filter, so (1) that the text of `nvox sip <id> blacklist|whitelist <map>` is numbers separated by
  `|` (kcc's entries are that reading; a text the router writes otherwise, such as a digit map with
  wildcards, shows as one entry that kcc can remove but whose parts it cannot), (2) the member names of
  the list in `show rc nvox` (the fake projects the text under `map`, like `digit-map`), (3) that the
  router accepts a number with a leading `+` and keeps a number with a leading zero as typed, and
  (4) that `no nvox sip <id> blacklist` takes the whole list away (the catalog says `no` exists). The
  live reads `show nvox blacklist <id>` and `show nvox whitelist <id>` are not used: their shape is
  unknown, and the configuration holds the text. The phone book has no command to add, edit or remove
  one contact in the catalog (`nvox phonebook import` reads a file the router stores and
  `nvox phonebook delete` empties it), so none is offered. A foreign change of a list made after kcc opens the
  change is caught by its conflict check and read-back. One made between the planner's read and that
  opening is not: the setting of the whole text overwrites it, and so does the second of two plans made
  from the same read (follow-up: compare the plan's read with the router when the change opens). The migration leaves out a list of several numbers (and a
  `digit-map`) as unsupported, because the CLI line check of `kcc-migrate`'s builder refuses a `|`;
  validating a text argument as a structured request there, with the text quoted in the sent line,
  would copy them (follow-up, not done).
- Follow-ups: `kcc-app`'s secret-template grammar and `kcc-catalog`'s CLI grammar each keep a copy
  of the rule that reads a manual's context markers (`config-*`, the command's own first word and
  `<first word>-<context>`); one owner would stop them drifting. `ntce/line.rs::around` and the
  `nvox` line planner share the neighbour sample through `around`, which still reads a
  secret-bearing line, so a credential's own line is read back by its replacement and never
  through it. The SIP line add, the DDNS add, the Wi-Fi network add and the filter profile add each
  carry their own five-outcome error type.

## IntelliQoS, the traffic monitor and the application filter (unverified on hardware)

- The owner's KN-1811 on 5.1.10 keeps no application filter profile, assignment or upstream rate
  limit, so the shapes of `show rc ntce filter profile`, `filter assign host|interface` and
  `upstream rate-limit` are assumed from the catalog's argument names and the router's content
  filter, and the decoders accept a list, one row or a map keyed by name for each. Every write is
  read back from the running-configuration text by the words of its own line, not from those
  nodes, so a router that prints them differently still verifies a change, and a read that
  does not decode fails with the path of the member, never a value.
- Unverified: (1) what the router prints for a profile (nested under `ntce` or as one line per
  member) and whether creating an existing profile again enters it; (2) whether a profile is on
  before `ntce filter profile <name> enable` and whether that line exists before 5.1 (the 4.3 and
  5.0 catalogs have none, so a profile is built and cannot be switched on from kcc there); (3)
  whether `no ntce filter assign host` without an address removes every assignment (the catalog's
  address is optional), which is why kcc always names the row; (4) the meaning of `permit` (kcc
  treats it as a whitelist, refuses to assign one with no rules and refuses to edit an
  assigned profile into one); (5) whether a profile that is
  assigned can be removed (kcc refuses); (6) that none of these settings needs a restart; (7) the
  unit of an upstream limit (the catalog types it an integer with no bounds, the router's page
  shows megabits per second; kcc refuses zero) and whether a limit can cut off the connection kcc
  uses (it is planned as a management change, so a limit is confirmed and runs under the
  recovery timer); (8) that an assignment to a segment is a management change is a precaution,
  not an observed effect.
- A profile addition plans twice: the caller's plan shows the lines and the risk, and the
  addition plans again under the lease so the name check and the rows read back beside it are
  current. Each plan reads each reference table once, so a profile with 100 rules costs two
  reads of the application table, not two hundred; the addition does not reuse the caller's
  plan on purpose.
- Follow-ups: `ntce/line.rs::around` repeats what `beside::beside` does with a stale-row rule a
  profile needs (it has several lines per name); `beside` still splits the planned line on white
  space, so a quoted word of free text never equals its configured, unquoted row there and its
  stale-row expectation cannot match, and a family that plans quoted text through it should
  use the tokenizer `around` uses. A verifier saw a role that holds `Write` but not `Read` cause
  the reads of a plan before it is refused over MCP (the generic open path, not compared with a
  neighbour tool); it can tell whether an item exists.
- The router refused `show ntce chart`, `group-summary`, `rrd` and `summary` with
  `Core::Configurator`/`Command::Root` errors, so kcc builds no reader for them; they are
  catalog-only. The analyser's per-application charts are therefore not shown.
- Not offered: a profile name with a space, quote or semicolon (the catalog validates a CLI line
  word by word and accepts no quoted word); a profile the router lists under such a name is
  shown and cannot be changed from kcc. The profile's `enable` is one-way (the catalog has no
  `no` form). The application filter page is a tab of the Network section, not of Internet Safety
  or DNS.
- The migration holds an assignment whose client is not registered (`known host`) on the target or
  in the source; a router that keeps a client only in `ip hotspot host` lines reads as lacking it.
- Follow-up (cost): applying a profile with 100 applications sends about 105 `GET
  /ci/running-config.txt` downloads, one whole-configuration download per read-back line, on the
  domain, Web, MCP and CLI paths; each is a router round trip. Batching the read-backs of one
  change into one download would remove it.

## File sharing and media (unverified on hardware)

- The owner's KN-1811 on 5.1.10 keeps no share, directory or other setting of these applications
  (only the `cifs` flags are configured), and its catalog is probed without DLNA, the torrent client
  and udpxy. The shapes of `show rc cifs share`, WebDAV's `enable` and `permissive` flags in
  `show rc ip http webdav` (no such node was captured; its `security-level` is assumed to be the object `{<level>: ...}` of the captured `show rc ip http proxy`),
  `show rc dlna`, `show rc torrent`, `show rc udpxy`, `show rc printer` with a printer and
  `show printers` with a printer are assumed from the catalog's argument names, and the decoders accept a map keyed by
  name, a list of rows or one row for each list. Every write is read back from the
  running-configuration text by the words of its own line, so a router that prints these nodes
  differently still verifies a change; a read that does not decode fails with the path of the
  member, never a value. A share or directory the page lists comes from the same assumed nodes:
  if the router prints them another way the page lists none and a removal is refused as absent.
- Unverified: (1) the syntax of a share's place (kcc requires `<volume>:/<path>`, refuses `..` and
  does not check the volume against `show media`); (2) whether `cifs permissive` and WebDAV's
  `permissive` mean "let connections in without checking rights" (kcc treats them as exposure:
  switching them on asks for the confirmation); (3) whether `dlna interface` takes more than one
  interface (kcc does not offer it, its `no` form takes the interface); (4) whether `torrent
  rpc-port <port> public` is the printed form of a remote control open to the Internet; (5) that
  none of these settings needs a restart; (6) the shape of the printers the router lists and
  whether `printer <id> <switch>` creates the printer's configuration; (7) that a share added
  while the SMB server is permissive is open to the whole network at once (planned as a
  management change as a precaution).
- Not offered: WebDAV's `root` (the catalog classes it an Action and only 5.1 has it), DLNA's
  `container`, `sort`, `db-directory` and `rescan`, the torrent client's `policy` and `reset`,
  udpxy's buffer and timeout settings, a printer's `name`, `port`, `type`, `firmware` and `debug`,
  AFP and FTP, and a DLNA directory's media type. The HTTP proxy entries (`ip http proxy`) belong
  to the KeenDNS access and are not repeated here.
- The torrent ports and WebDAV's level have no `no` form in the catalog, so they cannot be returned
  to a default from kcc; whether the router has a default for them is unknown.
- The page of the KN-1811 on 5.1 says DLNA, the torrent client and udpxy are missing because the
  catalog was probed without them; firmware 4.3 and 5.0 catalogs carry no such probe, so a router
  that lacks them on those lines is told by the router's own refusal of the line.

## Tunnel connections (PPTP, L2TP, SSTP, OpenVPN, IPIP, GRE, EoIP, IPv6-in-IPv4)

- No capture of a router with a tunnel connection exists: the owner's KN-1811 on 5.1.10 has none, and
  its catalog probe lacks `interface tunnel ...`, `interface openvpn ...` and `interface ipsec ...`.
  The interface names (`PPTP`, `L2TP`, `SSTP`, `OpenVPN`, `IPIP`, `Gre`, `EoIP`, `IPv6in4`), the
  `type` words, the shape of `peer`, `tunnel.source`, `tunnel.destination` and `tunnel.eoip.id` in
  `show rc interface` and the answer of a router to each line are assumed from the catalog and the
  manual; the fake router and `crates/kcc-testkit/BEHAVIOUR.md` mark them so. Verify on hardware that
  a new interface is down until `up`, that `no interface <name> up` takes it down, that the
  read-back of the server and the far end holds as the router prints them, and what the interface
  types of the five tunnel kinds are called in `show interface`.
- An IP tunnel is refused where the catalog's probe lacks its commands (the KN-1811 on 5.1); on
  4.3, whose catalog carries no probe, the router's own refusal of a line is what stops it, and the
  addition then removes the connection it made.
- OpenVPN and WireGuard connections are added by importing a profile (`interface <name> openvpn|wireguard
  import <url>`, 5.2 only). No capture holds the command, so what a router does with it is assumed
  and unverified on hardware: that it makes the interface down (the read-back fails, and the interface is
  removed again, on a router that brings it up), what it answers for an address it cannot fetch or
  a profile it cannot read (the answer's text is scrubbed of the address, but a router that fails the
  import without an error status is read back as a missing interface), whether it replaces every key
  and peer of an interface of that name, and whether it fetches synchronously (a stamp taken before the
  profile lands would make a failed import look foreign and leave the connection in place). An import over an existing
  connection is read back only as "the interface is still listed": the router echoes nothing of
  what it imported.
- The address of an import is checked as text: kcc resolves no name, so a name that points at the router or
  at a private address (a wildcard DNS name such as `127.0.0.1.nip.io`) is not refused, and the router's
  own address is compared only when the router is reached by the host the URL spells. The comparison with
  the router's own host cannot be exercised by the loopback fake router (its address is refused as
  loopback first), so only its comparison function is tested. Whether a router can fetch from an address
  of its own network is not known; refusing the private ranges is a safe default the owner may relax.
- The PPPoE Host-Uniq tag (`interface <name> pppoe host-uniq <hex>`, 5.2 only) is assumed to read back
  as `interface.<name>.pppoe.host-uniq` in `show rc interface`: no capture holds it. Verify on hardware
  that the tag is stored as typed (kcc sends lower case), that a wrong tag stops the session, and
  that `no interface <name> pppoe host-uniq` clears it.
- On-demand connections (`interface <name> standby enable`, `standby timeout`): the capture shows
  `standby.enable` and `standby.timeout.seconds` of two unconfigured Wireless ISP stations only. Verify
  on hardware how `show rc interface` reports a connection with a priority after `standby enable`,
  `no standby enable` (kcc accepts an absent member or `false`), `standby timeout` and
  `no standby timeout` (absent or 600), and that the Connection type of the router's web interface is
  this setting.
- The component identifiers of the tunnel kinds are unverified, so a migration does not wait for a
  component on the target.
- A connection's own settings beyond the ones the addition takes (`ipcp default-route`, `ip global`,
  MTU, `tunnel gre keepalive`, `ipsec` of an L2TP connection) are read nowhere and written nowhere.
- Migration: the password of a tunnel connection is copied as the router stores it
  (`interface <name> authentication password ns3 ...`); the same line of a PPPoE connection is still
  left out as unsupported, as before.

## Packet capture, cable test and self-test: unverified on hardware

The capture rule, Start and Reset rest on the catalog's `monitor capture interface` commands and
the run-10 capture of a KN-1811 on 5.1.10, whose `show monitor capture interface status` holds
one object per interface and whose `show monitor capture interface` is empty (the router had no
rule). No write was run. Check on a test router: (1) the words of `direction` (kcc offers `in`, `out`
and `both`; the catalog types the argument String); (2) whether a rule's lines appear in the running
configuration as `monitor capture interface <name> <field> ...` (kcc reads the rules and every
read-back from them) and whether `enable` is kept there at all (Start is read back from
`statistics.started` of the status answer, and a router that keeps no `enable` line shows none);
(3) what `reset` does: kcc takes it as stopping the capture and dropping the interface's rule and
data, and reads back that no line of the interface is left, so a router that only clears the data
fails that read-back; (4) that a capture ends by itself at its duration or size; (5) the shapes of
`show interface cable-diagnostics` and `show self-test` (the router refused both in the capture, so
kcc keeps their scalar members as flat rows) and that `interface <port> cable-diagnostics` is
accepted on the models that list it; (6) whether the cable test needs the port's link to be up.
The catalog has no `no` form for any capture command, so a single field cannot be cleared: Reset
and a new rule are the way back. Migration keeps skipping every `monitor` line
(`diagnostic-capture`): copying a rule's settings would make the planner hold each one as
`needs-input` (the catalog classes them above a write) and block the plan until it is left out.

Known limits of the rule planner. A rule may be set while a capture runs on the same interface:
kcc plans and sends it and the router decides what a running capture does with the new lines (its
answer is kept as the change's failure when it refuses); no capture shows the router's behaviour.
The filter text is part of the planned change, so the `Debug` text of a plan operation carries it;
no kcc log or audit entry prints a plan (audit entries name only the operation and the interface),
and the plan stays inside the process.

## Monitoring reads: Wi-Fi charts and client traffic (unverified on hardware)

- The capture of a KN-1811 on 5.1.10 holds none of `show interface <radio> channels`,
  `channel-utilization rrd`, `spectrum rrd`, `show ip hotspot summary`, `chart` and `<mac> rrd`: the
  router refused them without arguments (`Command::Root`, `Network::Interface::WifiRadio`; `chart`
  answered `Hotspot::AccountingView`). Their answer shapes (a list of points bare or under `data`,
  each `{t, v}`, `[t, v]` or a number; a ranking as a list of client rows) are assumed from the
  manuals and the firmware's other `rrd` reads, and the request shape (arguments as members of the
  command's own object, `detail` as the keyword string) is assumed from the catalog. A shape the
  decoder does not know shows as an empty series, not as an error.
- The catalog marks `channel-utilization rrd` and `spectrum rrd` absent on the KN-1811 (and
  `show ip hotspot chart` exists only on it); kcc refuses them there before sending and the Web says
  the router does not offer the chart. Whether another model answers them as assumed is unchecked.
- Values are kept in whole units (a fraction is dropped), which suits counters, speeds and
  percentages but not a series that measures below one unit.
- `kcc-capture` has no item for a read that needs a radio or a client; the live step reads them by
  hand (see the claim of unit C7). `kcc-telemetry` still charts only the per-interface gauges.
- The Interfaces page's Bridge members and WireGuard columns read the `bridge.interface[]` and `wireguard` members of `show interface` as the run-10 capture shapes them. Unverified on hardware: that `last-handshake` 2147483647 means "never" on every firmware (the VPN page makes the same assumption), that the status word is shown as the router words it, and that a router with hundreds of peers answers `show interface` quickly; the fake's values (link up, peers offline, no traffic) are assumed.

## File manager and file permissions (unit C8): unverified on hardware

The owner kept these commands off a real router, so everything below was run only against the fake router
(`kcc-testkit`, `crates/kcc-testkit/BEHAVIOUR.md`) and no capture item or live test exists for it.

- The shape of the `ls` answer (`{"entry":[{"name","type","size"}]}`, `type` `file` or `directory`), the
  request (`POST /rci/ls` with `{"directory": ...}`), the `more` answer (`{"text": ...}`), the path words a
  router accepts (`<volume>:/<name>`, which volume names `show media` gives), whether `erase` removes an empty
  directory and refuses a full one, and the `show rc access`
  rows (`{"directory","user","mode"}`) are all assumed from the catalog.
- A copy is refused when its destination is listed, because a listing cannot tell a replaced file from a same-size
  file that was not replaced; whether `copy` would replace a file on a real router is therefore never exercised.
- Viewing a file's text needs the destructive permission (named constant `VIEW_PERMISSION` in the domain's `files.rs`); the owner
  may relax it to write. A file can hold a password hash or a key and only configuration-syntax secrets are redacted.
- The listing is read whole and cut after the read; a router with a very large directory still sends it all.
- The read-back of a permission row checks up to 64 other rows beside the changed one.
- The user-storage rule (erase and copy refuse a volume `show media` does not list and names starting with `startup-config`, `running-config`, `default-config` or `firmware`) is a conservative guess from the owner's decision: whether a real router lists its internal storage as media, and the exact names of its system files, are unverified; an ordinary file whose name starts with one of those words on a USB drive is refused too.
- The file manager pages do not read the listing back after a change: the outcome says what happened and the page is
  reloaded by hand.

## Wireless ISP: unverified on hardware

- Wireless ISP (`kcc wifi uplink ...`, the Wireless ISP table of the Wi-Fi page) is built from the run-10 capture of a KN-1811 on 5.1.10, which holds two unconfigured stations (`show interface` rows of type `WifiStation`, `show rc interface` nodes with `encryption`, `ip`, `security-level` and `standby`) and the router's refusal of `show interface wps status` without a station, and from the catalog. Unverified on hardware: (1) the members of a configured station in `show rc interface` (`ssid`, `authentication.wpa-psk`, `up`, one `true` member of `encryption` per security word); (2) the answer of `show interface wps status` for a station (read as the text of `status` or `state`) and which direction (`receive`) the WPS push button of a station takes; (3) that `no interface <station> up|ssid|authentication wpa-psk|encryption <word>|description` clears each line and leaves the interface itself in place; (4) that a router accepts `encryption wpa3` or `owe` beside the stock `encryption enable` of a station; (5) whether a station on the path kcc reaches the router through is always seen as management (the verdict fails closed when the topology cannot tell).
- No scan for networks: the catalog has no `interface <station> scan` command (`interface mobile scan` is the only scan), so kcc cannot validate the line. The router's command tree has to be probed (`help interface <station> scan`) and the catalog regenerated before a scan and its result read (`show interface <station> scan`, assumed) can be offered.
- A station's IPv4 settings (manual address, TTL), IPv6 mode, channel and BSSID, and its ping check are not offered: a connection keeps the router's stock settings (DHCP, automatic channel).

## TLS provider (aws-lc-rs, post-quantum hybrid): unverified

- Whether a KeeneticOS 5.2 router's HTTPS requires `X25519MLKEM768` has not been checked against a router: every TLS client and server kcc builds offers it first and keeps `X25519`, `secp256r1` and `secp384r1` behind it, and the tests negotiate each group over loopback only.
- The ClientHello that carries the hybrid key share is 1461 bytes (read with `openssl s_server -msg`), far larger than a classical one. An old middlebox or an embedded TLS stack on a 5.0 or 5.1 router may mishandle it, and no setting turns the hybrid off; the first real read-only run against such a router shows whether it matters.
- The aws-lc-sys build was run for Linux glibc and musl only. macOS (`aarch64-apple-darwin`, including the `__eh_frame` link) and Windows (MSVC, the prebuilt NASM objects) are first built by CI, and so is the container image.
- The Entware SSH client (russh) on its aws-lc-rs backend was checked against an OpenSSH server and the fake Entware server; a Dropbear on a real Entware box was not.
- `crypto::install_default` refuses a process whose TLS default does not offer the hybrid group first, but the error it returns is the generic "HTTP client or its TLS provider could not be built": `main` prints it as "cannot set up TLS" without naming the cause. A dedicated error cause would need a message in every language.

## Lockout policies and the configuration backup: unverified on hardware

- Lockout policies (`kcc system lockouts|lockout`, the Security page, `kcc_system_write` `lockout`, `kcc_system_read` `lockout`): the set commands are in the catalog since 2.08 and the counters were captured on a KeeneticOS 5.2.2 NC-1812, but no capture holds a configured policy. Unverified on hardware: (1) that the running configuration prints the policy as `ip <service> lockout-policy <threshold> <duration> <window>` (a router that prints another shape lists no configured policy and fails the read-back of a change); (2) the units and ranges are taken from the CLI manual text of the 5.1 line (failed sign-ins, minutes, minutes; ranges per service in `Service::bounds`), the 5.2 manual was not at hand and is assumed to agree, and no router has confirmed them; likewise the reset: the manual says `lockout-policy 0` resets to the default (5, 15, 3) and the `no` form disables detection, but whether the default is printed as a running-configuration line afterwards is unknown (kcc reads the reset back as "the policy line it found is gone"; a router that prints the default line fails that read-back loudly), and a policy line equal to the default has nothing to reset; a `Disable protection` action is not offered (a security downgrade; owner decision); (3) that the FTP and VPN server policies exist on every model (their counter reads answered `not-found` on the captured router). The catalog's Telnet synopsis is corrected by hand in `catalog/*/ip.json` and `catalog/synopsis-errata.json` (the manual misspells its context marker `cconfig-telnet`): rerun `cargo xtask catalog build` for each line when the manuals are fetched, to confirm the build produces the same text.
- Configuration backup (`kcc system backup-status|backup-password|backup-image|backup-discard|backup-commit`, the Security page, `backup_*` of `kcc_system_write`): `system backup password set|reset|commit` and `show system backup status` come from the 5.2 release notes and were never seen on a router except the status read. Unverified on hardware: (1) that a password line `system backup password set <password>` is accepted and read back by the status's `password-set`; (2) that `copy flash:/backup <destination>` writes the encrypted image and what it needs; (3) the restore states other than `NO_CONFIGURATION` and what `system backup reset` and `commit` do. Not offered: restoring an image (`copy <image> flash:/backup <password>`), because the catalog's `copy` takes no password argument, and `system backup password generate|validate`, because their answers are unknown and could carry the password. That is a scope gap for the owner, not a decision made on hardware evidence: no capture shows what `generate` returns (it would reveal a password) or what `validate` answers, so kcc invents no shape for them and offers neither on any surface; the raw catalog classes keep `kcc rci` away from them. The 8 to 64 character rule for the password is kcc's own and assumed (the router's rule is unknown). Creating an image takes `Write`, like copying a file to a new name in storage (a name that exists is refused; kcc has no file download, and viewing a file's content needs `Destructive`), although the catalog classes a raw `copy` Destructive because it can overwrite; whether an image of the whole device configuration should need more is an owner call. A restore state counts as restored when the router names one other than `NO_CONFIGURATION` (the other states are unseen); an absent or blank state offers neither discard nor commit.

## System security page (KeeneticOS 5.2): what is missing and unverified

- Connection limits panel: unverified on hardware that "public" is the count from outside and "private" the count from the home network (the vendor help's External and Internal), and that "Tracked" lockout sources are `current-quarantine`.
- Not offered: the router's Security Log view (events Boot, Reboot, Shutdown, Login, Logout, Configuration, Other with `login-name`, `credential`, `remote-address`, `session-token`, `user-agent`). No capture holds those fields (the captured `show log` entries carry label, level and message only) and the rule that selects security events is unknown. It needs a capture of the router page's requests. Some of those fields identify sign-in sessions and would need redaction.
- Not offered: switching brute-force protection off and on (the router page has the switch; `no ip <service> lockout-policy` disables it). Owner decision; how the running configuration prints a disabled service is also unknown, so the Security page shows such a service as running the router default.

## Keyword filter (`ip hotspot filter`): unverified on hardware

- Nothing of the keyword filter is captured: the run-11 router (5.2.2) lists the component but answers `show ip hotspot filter profile` with nothing usable, and its `show rc ip hotspot` has no `filter` node. The shapes (`filter.profile` keyed by name, `filter.assign.host[]` and `interface[]`, the `object-group.fqdn-keyword` lists) are assumed from the catalog; the first live read decides them.
- Unverified: whether the router prints a profile nested under `ip hotspot` or as one line per setting (the read-back compares the flattened words, so both read back), whether `no ip hotspot filter profile <name> enable` switches a profile off, and whether `no ip hotspot filter assign host` without an address removes every client's assignment (kcc never sends it).
- The brief names `object-group fqdn` as the keyword groups; the 5.2 catalog also has `object-group fqdn-keyword` (include only), so a profile may name a group of either kind and the page lists both. Writing keyword groups from kcc is not offered.
- The migration does not check that the keyword group a profile names exists on the target.

## VRRP tracking and routes by domain list: unverified on hardware

- The `show rc track` shape of a populated router (`track.<id>` as `{"ip-routing": {"interface"}}` or `{"list-boolean": {"composition"}}`), an interface's `vrrp.group` rows (`group` and a `track` list of `track` and `decrement`), the `show track object` rows (`id`, `type`, `state`) and a policy's `dns-proxy.route` rows (`group`, `gateway`, `interface`, `auto`, `reject`) are assumed: the router they were captured from (KeeneticOS 5.2.2) keeps no tracking object, VRRP group or policy route by domain list, so `show rc track` and `show track object` answered an empty object. A row of another shape is refused, so a wrong guess fails closed (the Routing page lists the policy as unreadable) until the shapes are read from a router that keeps them.
- Whether removing a tracking object takes the VRRP attachments of the object with it is unknown: the read-back accepts both.
- The values `track list-boolean` takes as a composition type, and what members a list-boolean object combines, are not in the catalog; kcc sends one word and the router decides.

## xDSL statistics and the WireGuard server listen port and client routing (KeeneticOS 5.2): unverified on hardware

- The xDSL counters (`kcc interfaces dsl-stats`, the interface drawer) decode the shape the catalog's description gives (`ds` and `us` objects of `fec`, `crc`, `hec`, `es`, `ses` and `uas`); the owner's router has no DSL port and no capture holds the answer, so the shape, the interface type word of a DSL line (`Dsl`, `Adsl` or `Vdsl` is matched) and the error status a router without DSL answers have to be checked on a router with a DSL port.
- The WireGuard client routing mode has no command of its own in the 5.2 catalog: kcc reads all traffic as the IPv4 default range (`0.0.0.0 0.0.0.0`) among a peer's allowed ranges and writes it through `allow-ips`. Whether the router's own "all traffic" mode also keeps an IPv6 range, and whether 5.2.2's corrected allowed ranges of server clients differ, has to be checked on a router with the WireGuard server component (`show rc wireguard-server` was not answered on the captured router).
- Only the exact IPv4 default range (`0.0.0.0 0.0.0.0`) reads as all traffic: a peer that covers the whole IPv4 space with two halves (`0.0.0.0/1` and `128.0.0.0/1`) or a range that merely starts at `0.0.0.0` reads as local and custom networks, so "local and custom" is refused as already held for such a peer although it routes all IPv4 traffic, and "all traffic" adds the default range next to the halves. Whether the router's own mode treats the halves as all traffic has to be checked on hardware.
- A KeeneticOS 5.2.2 router lists IPv6 allowed ranges of a WireGuard peer as `{address, mask}` with the prefix length as the mask (run-11 capture). kcc reads them, but cannot remove or add them: the catalog's `mask` is an IPv4 netmask and the command form for an IPv6 range is unverified, so their removal is refused as an invalid `mask`.
- kcc writes IPv4 allowed ranges only, so a peer that routes all IPv6 traffic through `::/0` still reads as local and custom networks only when it has no IPv4 default range, and a change of the mode never touches its IPv6 ranges.

## Recovery timer opt-in: open points

- On the owner's KeeneticOS 5.2.2 it is not proven what `show last-change` says for a
  fail-safe mode that is on and idle, what an arm answers when it was already on, or whether a
  disarm over RCI turns the mode off across a reboot. Confirm on a spare router.
- Why the router rebooted on 2026-12-25 (about 21 s after an accepted disarm) is not
  explained by kcc's log; the router's own log is needed.
- MCP migrations and preset applies that asked for the timer are not renewed after the apply.
- A CLI `migrate finish` / `preset finish` relies on the operator repeating `--fail-safe`;
  the run record does not say whether a timer was armed.
- `system reboot <n>` outside router mode replaces a reboot someone else scheduled; kcc
  cannot read one reliably.

