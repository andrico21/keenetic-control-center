# Fake router behaviour

`disconnect_after_parse` applies the matching parser command then resets its TCP
connection and subsequent connections. `disconnect_before_parse` resets them without
executing the command. These opt-in faults simulate loss of management connectivity;
they do not stop the simulated recovery timer or alter its state. This is assumed
fault injection, not captured hardware behaviour.

`kcc_testkit::bracket` holds the management safety bracket as the fake router sees it.
`Recovery` names the mechanism kcc arms (`FailSafeTimer` on a router reporting the
`router` system mode, `ScheduledReboot` otherwise) with its arm and disarm parser lines
(`system configuration fail-safe timer reboot 300` / `no system configuration fail-safe
timer`, `system reboot 300` / `no system reboot`). `Fate` is the shared table of
the ways a bracket fails (`OutcomeUnknown`, `DisarmRefused`, `NotSent`, `ArmRefused`,
`WorkRefused`, all listed in `Fate::ALL`); `Fate::faults(recovery, work)`
builds the `FaultInjection` that causes it around the parser line `work`. The Web and MCP
tests map each fate to their own code and message; the domain tests keep the
full matrix.

What `kcc-testkit`'s `FakeRouter` simulates, and where each behaviour comes from.

Sources:

- **R-RCI**: [Eralde/rci-tools](https://github.com/Eralde/rci-tools) `docs/AUTH.md`
  (ndw2 login) and `docs/RCI_API.md` (resource kinds, root batching, `show rc`/`show sc`,
  `no`, DELETE). Documented behaviour of real routers.
- **R-RS**: [hexqnt/keenetic-rci](https://github.com/hexqnt/keenetic-rci) @ `b7f3f79`
  (MIT OR Apache-2.0). The ndw2 known-answer vector in `src/ndw2.rs` and the shape of the
  `show version`, `show identification`, `show system` and `show interface` fixtures are
  adapted from its `src/auth.rs` and `tests/fixtures/`.
- **captured**: the shape was seen in a read-only capture of a real KN-1811 on firmware
  5.1.10 (`kcc-capture`, see `CONTRIBUTING.md`); the committed real-shape fixtures under
  `fixtures/KN-1811/real-5.1.10/` follow it with synthetic values. A resource marked
  **captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0** is captured on that one model and
  line; every other model and line (4.3, 5.0, 5.2) answers the same shape only by
  assumption. Where a marker names only part of a resource, the rest of it is assumed.
- **assumed**: chosen for the simulator from R-CLI/R-RCI documentation, not confirmed
  against a router. The live probe was not run because no hardware was available; see
  `spikes/live-router/RESULT.md` and `.omo/evidence/task-53-keenetic-control-center.json`.
  Only the shapes marked captured have a hardware source.

## Profiles

| Model | Product (`X-NDM-Product`) | Realm | Firmware profiles |
|-------|---------------------------|-------|-------------------|
| `KN-1811` | Titan | `Keenetic Ultra` | 5.1.3, 5.0.12, 4.3.9 |
| `KN-1010` | Giga | `Keenetic Giga` | 5.1.3 |
| `KN-3810` | Hopper | `Keenetic Hopper` | 5.1.3, 4.3.9 |
| `NC-3013` | Speedster | `Netcraze Speedster` | 5.1.3 |

- The 5.1 profiles are seeded from `fixtures/<hw_id>/settings.json` and
  `fixtures/<hw_id>/show.json`. The seeds are synthetic values (the real shapes are the
  ones marked captured): MACs are `02:00:00:*`, addresses come from 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24,
  serials are zeros. Port counts differ per model (`KN-3810` and `NC-3013` have one LAN
  port fewer). **assumed**
- **`KN-1811` 4.3.9, `KN-1811` 5.0.12 and `KN-3810` 4.3.9 are `assumed
  (documentation-derived)`.** There is no 4.3 or 5.0 hardware. These profiles start from
  the model's 5.1 seed and drop every JSON pointer listed in `fixtures/derived/4.3.json`
  or `fixtures/derived/5.0.json`. Today that list holds `ipv6 access-list` (documented
  from the 5.1.1 CLI on). It grows when the 4.3/5.0 catalogs name more
  commands and fields absent from those lines.
- `show version` reports the profile's `title` and `release` (`5.1.3`/`5.01.C.3.0-0`,
  `5.0.12`/`5.00.C.12.0-0`, `4.3.9`/`4.03.C.9.0-0`) unless the builder overrides them.
  The release strings are **assumed**.

## Authentication (`/auth`)

| Behaviour | Source |
|-----------|--------|
| `GET /auth` without a valid session: 401 with `WWW-Authenticate: x-ndw2-interactive realm=".." challenge=".." session_id=".." session_cookie=".."`, `X-NDM-Realm`, `X-NDM-Challenge`, `X-NDM-Product`, `Set-Cookie: <NAME>=<sid>; Path=/; SameSite=Strict; Max-Age=300` | R-RCI (real routers send `SameSite=Lax`; the plan pins `Strict`) |
| Cookie name: 12 random uppercase letters, fixed per server instance; session id 16, challenge 32 random uppercase letters | R-RCI examples; lengths **assumed** |
| Every `GET /auth` without a valid session opens a new session with a new challenge | **assumed** |
| `POST /auth {"login","password"}` accepts `sha256hex(challenge + md5hex(login:realm:password))` (lowercase) for the cookie's session: 200 `{}`; anything else 401 with an empty body, and the challenge stays the same | R-RCI hash; failure handling **assumed** |
| `GET /auth` with a valid session: 200 `{}` | R-RCI status; body **assumed** |
| `DELETE /auth`: ends the session, 200 `{}`; 401 without a valid session | **assumed** |
| Sessions expire after 300 s idle (sliding: every authenticated request refreshes them) | `Max-Age=300` from R-RCI; sliding **assumed** |
| Every `/rci` request without a valid session: 401, empty body (checked before the body is read) | plan |
| The auth fixture (`auth_fixture`, not the main fake router) offers ndw4 beside ndw2 in two `WWW-Authenticate` headers whose ndw4 shape `Options::ndw4_header` selects: `Documented` (`realm`, `endpoint`), `Keenetic52` (`endpoint` `/auth` and `data`, no `realm`; the three ndw4 phases are POSTs to `/auth` beside the ndw2 password POST, told apart by a `nonce` in the body) and `Unusable` (no `endpoint`) | `Documented`: the public description (Eralde/rci-tools); `Keenetic52`: a read-only probe of a real KeeneticOS 5.2.2 router (header names and value lengths only: `x-ndw2-interactive` with `realm`, `challenge`, `session_id`, `session_cookie`; `x-ndw4-interactive` with `endpoint` and `data` only; `X-NDM-Realm`, `X-NDM-Challenge`, `X-NDM-Data`, `X-NDM-Product`, `Set-Cookie`). The ndw4 exchange on that router is not captured |
| The auth fixture ends the ndw4 exchange as `Options::ndw4_finish` says: `Accept` (the confirmation is 200 and `GET /auth` with the cookie is 200), `RefuseConfirmation` (401 without data), `UnreadableConfirmation` (200 with an `X-NDM-Data` header that is not base64) and `RefuseSessionCheck` (the confirmation is 200, `GET /auth` with the cookie is 401) | Not observed on any router: the public clients (Eralde/rci-tools `ndw4-auth.protocol.ts`, Muratovnik/routevane `ndw4.go`) take only the status of the confirmation and re-read `GET /auth`; these faults exist so kcc's diagnostics of each request can be tested, not as a claim about what a router does |
| `Options::ndw4_account = Legacy` (the auth fixture): the first ndw4 phase is answered 401 with the two `WWW-Authenticate` challenge lines, no `X-NDM-Data` and no `Set-Cookie` (counted in `Counts::refused_logins`); that challenge's session is spent, so an ndw2 password POST on it is refused until the next `GET /auth` | The 401 without `X-NDM-Data` and its header names: the first ndw4 phase on a real KeeneticOS 5.2.2 router (Netcraze Ultra NC-1812) for an account whose password predates 5.2 (read-only probe, header names and counts only); the same answer and the web interface signing in with ndw2 after it: cataseven/Keenetic-Router-Pro issue #71 (5.2 Beta 0, 5.2.1, 5.2.2). The spent session is that client's statement (`ndw4.py`: "a fresh GET /auth is needed"), not observed by kcc |

## RCI (`/rci/`)

`FaultInjection::refuse_batch_pointer` refuses each root batch item containing the
configured JSON pointer before applying it. The HTTP response remains 200 and has
one ordered response per item; refused items contain an RCI error status. Other
items execute normally. This is assumed fault injection for completion reporting,
not captured router behavior.

| Behaviour | Source |
|-----------|--------|
| `GET /rci/` returns the whole settings tree; `GET /rci/<path>` the node at `<path>` | R-RCI |
| `?name=X` on a named collection (e.g. `interface`) selects entry `X`; as the last step the answer is `{"X": {..}}`, mid-path it descends (`/rci/interface/traffic-shape?name=X`) | R-RCI |
| `?name=` / `?mac=` on an array selects the first member with that field | R-RCI (`ip hotspot host`) |
| Unknown settings path or unmatched selector: 404, empty body | **assumed** |
| `POST /rci/` and `POST /rci/<path>` take an object or an array; an array is applied in order and answered with an array | R-RCI |
| Answers mirror the request; each written leaf answers `{"status":[{"status":"message","code":"0","ident":"FakeRouter","message":".."}]}` | R-RCI shape; codes/idents **assumed** |
| Fields the tree does not know are dropped from the answer, so a body of only unknown fields answers `{}` and changes nothing | R-RCI (`{}` for empty), plan |
| `"no": true` deletes the addressed node, or matching array members (`name`/`mac`, all members without an identity) | R-RCI |
| New keys under `interface` (or `{"name": ".."}`) create an entry | R-RCI |
| An array member body with `name`/`mac` updates the matching member or appends one | **assumed** |
| A POST to a path that does not exist answers `{}` | **assumed** |
| `DELETE /rci/<path>?name=..|mac=..` removes the node: 200 with a status, 404 if absent | R-RCI; 404 **assumed** |
| Bodies over 1 MiB: 413 | R-RCI ("about a megabyte"), exact limit **assumed** |
| Bodies that are not JSON: 400 | **assumed** |
| `/rci` without the trailing slash: 405 for every method | plan |

### Command completion (`help`)

A root item `{"help": [prefix, ..]}` is a pure query: it completes a prefix of a command
line and executes nothing (the request log lists its prefixes in `RequestRecord::help_prefixes`
and no parser line). The answer is `{"help": [{"help": {"completion": .., "hint": .., "command": {<keyword>: {"description": ..}}}}, ..]}`,
one entry per prefix. The answers have two sources, chosen once per fake: the offline
catalog of the profile's firmware line (the default, which the console completion tests
use) or, when a test asks with `FaultInjection::help_from_tree`, a synthetic command tree
(which the `kcc-capture --complete` crawler tests walk).

| Behaviour | Source |
|-----------|--------|
| The request and response shapes: a list of prefixes per item, one `{"help": {..}}` entry per prefix, `completion` and `hint` strings, `command` a dictionary of keyword to `{"description"}`; a prefix that is a whole word without a trailing space answers no `command` member | **captured: KN-1811 5.1.10 (request and response shape from a browser capture); assumed: other models, 4.3, 5.0** |
| The empty prefix lists the first words of a line | **captured: KN-1811 5.1.10 (crawl of the router's own command tree); assumed: other models, 4.3, 5.0** |
| The keywords come from the offline catalog of the profile's firmware line and model (`Catalog::next_words`); a position that takes a value answers no keyword and the hint `{<argument name>}` | **assumed** |
| The descriptions are synthetic (`Synthetic description of <keyword>.`): the catalog carries no manual text | **assumed** |
| A word being typed (no trailing space) lists the keywords that start with it and `completion` holds what they share beyond it | **assumed** |
| The catalog source offers only commands the router lists: a command marked `hidden` (the router answers it but does not list it) and one the profile's model lacks (`absent_on`) are not offered | **assumed** (the catalog's marks come from a crawl of a KN-1811 on 5.1.10) |
| A prefix no command starts with answers an empty `command` | **assumed** |
| `FaultInjection::help_from_tree` answers every `help` item from the synthetic tree `fixtures/help-tree.json` (invented keywords, hints, `cr` marks and interface-type variants such as `{name}~Bridge`; one description for every keyword) in place of the catalog; a line of whole words walks the tree, a partial word filters the keywords | **assumed** (synthetic tree, the shape as above) |
| `FaultInjection::help_unknown` answers every `help` item with an error status, as a firmware without the command, whichever source would answer | **assumed** fault injection |
| `FaultInjection::help_answer` plants the members of the entry of one exact prefix of the catalog source | **assumed** fault injection |

The committed real-shape answer of `help show ` is `fixtures/KN-1811/ui-5.1.10/help-show.json`
(three keywords with invented descriptions); it lives apart from `real-5.1.10/` because that
directory holds only the items `kcc-capture` reads, and the capture parity test compares each
file there with the capture item of the same name.

## Show and read-through

Bridge `include` and `inherit` membership from the settings seed is also inserted
into running and startup configuration text. Both stores start saved and describe
the same members as `show rc`. This additive simulator behavior is assumed;
the spelling used by real router firmware has not been hardware-verified.

| Behaviour | Source |
|-----------|--------|
| `GET`/`POST /rci/show/<path>` answer from the profile's show fixtures; a missing fixture is 404 with an empty body | plan |
| `?name=`/`?mac=` (or string fields of a POST body) narrow a show fixture: an object keyed by name yields the entry, an array the first matching member | R-RS `show interface` shape; narrowing **assumed** |
| In a root POST, `{"show": {"system": {}}}` and `{"show": {"clock": {"date": {}}}}` answer the fixture nested in the request shape; unknown shows answer `{}` | R-RCI |
| `{"show": {"rc": ..}}` and `{"show": {"sc": ..}}` fill the request shape from the JSON settings tree | R-RCI |
| `{"show": {"rc": {}}}` and `{"show": {"sc": {}}}`, naming no member, answer `{"show":{"rc":{}}}` (`sc` alike), never the whole configuration; `{"show": {"rc": {"user": {}}}}` answers that subtree. Replay mode is the same | **captured: KeeneticOS 5.2.2** (`rc`; `sc` and other lines assumed) |
| `show rc` asking a top-level node the running configuration lacks: the whole node, or one path below it, answers the node as `{"status":[{"status":"error","code":"1179781","ident":"Core::Configurator","message":"not found: <node>"}]}`; two or more sub-keys directly under it fail the whole request (one item or a batch) with HTTP 500 and an empty body. A root `rc_fixture` holding such a status answers the same way, also in replay mode | **captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0** (500 for two sub-keys, the not-found status for the whole node); the status's place under the node and the rule for nodes below the top level are assumed |
| `GET /rci/whoami` returns `{"name": <login>, "tags": [..]}` | R-RCI names `whoami` as readonly; shape **assumed** |

All profiles add the same deterministic synthetic baseline after model-specific seed loading
and older-firmware removals. The baseline's values are synthetic and **assumed**; the shapes
marked captured below follow the capture. It contains:

- six `show ip hotspot` clients spanning wired/wireless and registered/unregistered states,
  matching DHCP bindings, ARP neighbours and wireless associations; `show associations`
  answers `{"station": [...]}` with the router's field names (`ap`, `rxrate`, `txrate`,
  `rxbytes`, `txbytes`, `uptime`, ...) and no per-station SSID. **captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**;
- clients, DHCP bindings, ARP and `show rc ip dhcp host` answer in the router's own shape
  (**captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**): `show ip hotspot` is
  `{"host":[...]}` with `rxbytes`/`txbytes`, `hostname`, `active` and an `interface`
  object `{id, name, description}` on connected hosts only (a registration of an unseen
  MAC adds an offline host without one); `show ip dhcp bindings` is `{"lease":[...]}`
  with `ip`, `name`, `hostname`, `via` and `expires` in seconds or `infinity` (one seed
  lease and every static `ip dhcp host` lease); `show ip arp` is a bare list whose rows
  carry `name` and `state` `REACHABLE`; `show rc ip dhcp host` rows are `{mac, ip}`. A
  test fixture given as a bare list is served as a bare list;
- `Bridge0` with `192.0.2.1`, Internet-facing `ISP`, 2.4/5 GHz `WifiMaster0`/`WifiMaster1`,
  access points, and numeric `show interface stat` counters keyed by interface id;
- policy, IPv4/IPv6 route, DNS proxy, media, USB, schedule, KeenDNS, mesh-member and UPnP
  redirect answers;
- storage answers (**captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**): `show
  media` is an object keyed by medium name (`Media0`) whose fields (`bus`, `ejectable`,
  `removable`, `state`, `size` as decimal text, `initialize-supported`, ...) hold a
  `partition` object keyed by partition id (`Partition1`: `id`, `label`, `uuid`, `fstype`,
  `state`, `total` and `free` as decimal text, ...); `show usb` answers `{"device": {<id>:
  {...}}}` with the router's upper-case `DEVICE`/`DEVPATH` and `port`, `power-control`,
  `subsystem`, `usb-version` (no `id`, `connected` or vendor); `show upnp redirect`
  answers `{}` when nothing is redirected. After `media <name> initialize <preset>` the
  medium lists no partition for two `show media` reads and then its partitions with the
  new `fstype` (an old-style list fixture keeps its `filesystem` field instead);
- `show rc interface <name>` projects `ip access-group <acl> in|out` bindings from the
  mutable configuration. **assumed**
- each radio (`WifiMaster0`, `WifiMaster1`) keeps its country code only in `show rc
  interface`, as `country-code: {"code": <text>}` (seed `ZZ`; `interface <radio>
  country-code <code>` replaces it); `show interface` never reports a country code.
  **captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**
- the options of a radio sit in its `show rc interface` node: `tx-burst`, `downlink-mumimo`,
  `uplink-mumimo`, `downlink-ofdma`, `uplink-ofdma`, `target-waketime`, `spatial-reuse` and
  `vht` as a member `true`, `beamforming` as `{"explicit": true}` or `{"implicit": true}` and
  `compatibility` as `[{"annex": <text>}]`; the committed real-shape fixture holds the members
  the capture shows, `show interface` never reports them, and a line `no interface <radio>
  <option>` removes the member (a router that keeps an explicit `false` is **assumed** not
  to be modelled; the read treats `false` and an absent member both as not on). The members
  and the plain positive line each option leaves in the running configuration are
  **captured: KN-1811 5.1.10 (run 8 and 9); assumed: other models, 4.3, 5.0**; `downlink-ofdma`,
  `uplink-ofdma` and `beamforming implicit` are in the catalog but in no capture (**assumed**
  shape, the same as the captured switches)
- The radio options are gated by the catalog's `models` list only for the models the catalog
  lists (KN-1811, KN-3810 and the other models of the manuals); the fake `KN-1010` and
  `NC-3013` are not catalog models, so they get the union view and every option plans (a router
  that lacks one would refuse the line and its read-back would fail). `interface compatibility`
  has no `no` form in the catalog: the Wi-Fi standard cannot be returned to the router default.
- Wi-Fi networks, the `mws wlan <id>` groups, are the `wlan` object of `show rc mws`
  (`enable`, `ssid.name`, `encryption`, `bind.interface`, `band`, `band-steering.enable`,
  `ft.{enable,mdid,iapp.key}`, `mlo.enable`, `peer-isolation`, `rrm.enable`, `wps.enable`,
  `wpa.psk`), projected from the mutable configuration only when it holds a group, so a
  router without one answers the node as not found. A router answers the 802.11r key and the
  password as the text it stores: the fake does the same for the key and keeps the password
  as a presence marker (`<redacted>`); the request log records a `wpa psk` and an `iapp key`
  line as secret-bearing. `mlo` and `wps` members are in the catalog, in no capture
  (**assumed** shape). **captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0** (4.3
  and 5.0 have no `mws wlan` command in their catalogs)
- 450 synthetic `show ip nat` rows (more than two pages of 200) in the router's row shape
  (`protocol`, `src`, `sport`, `dst`, `dport`, `src-out`, `sport-out`, `dst-out`, `dport-out`,
  `bytes`, `packets`, `bytes-out`, `packets-out`); `show ip nat` ignores `offset` and `limit`
  and answers every row. **captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**
- `show ipv6 route` answers `{"route6": [...]}` (the fixture rows, then the running static
  routes) and `show ip policy` an object keyed by policy name whose entries hold
  `description`, `mark`, `route4.route`, `route6.route6`, `table4` and `table6`; `show ip
  route` stays a bare list. **captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**

- DNS servers (**captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**): `show rc
  dns-proxy` keeps each encrypted upstream as an object whose members are the catalog's
  argument names, only those the line gives: `tls.upstream[]` `{address, port (number),
  fqdn, interface}` (captured); `https.upstream[]` `{url, format}` (observed once on
  KN-1811 5.1.10, in a read-only read during todo 25; not in the retained captures);
  `hash` and `domain` (assumed). A protocol without upstreams has no member. `show rc ip
  name-server` rows are `{address, domain, interface}` with only the given arguments, an
  empty domain kept as `""` (`ip name-server <address> "" on <interface>`); a fresh router
  has none. An `ip name-server` line, and its `no` form, names one exact row: rows of one
  address with another domain or interface stay (the router keeps several such rows:
  captured; that a `no` line removes only its exact row is **assumed**). `show
  dns-proxy` answers
  `{"proxy-status": [...]}`: one row (`proxy-name`, `proxy-config`, `proxy-stat`) whose
  `proxy-tls.server-tls[]` (`address`, `port` number, `sni`, `spki`, `interface`, `domain`)
  and `proxy-https.server-https[]` (`uri`, `format`, `spki`, `interface`, `domain`) list
  the upstreams with `""` for an unset field (`{}` when there are none); it has no `tls` or
  `https` member.
- DNS entries: `show rc object-group` answers `{"fqdn": {<list>: {description,
  include[{address}], exclude[{address}]}}}`, a map keyed by list name with only the
  members the list has (captured: `description`, `include`; **assumed**: `exclude` alike);
  `show rc dns-proxy` `route[]` rows are `{group, gateway, interface, auto, reject,
  comment, index}` (captured with both flags set, `comment` `""` and a 32-hex-digit
  `index`; **assumed**: an unset flag is absent, the fake's `index` is the MD5 of the
  route's words). A route line `dns-proxy route object-group <list> [<gateway>]
  [<interface>] [auto] [reject]` replaces the route of the same list and interface, and
  `no dns-proxy route object-group <list> [<interface>]` removes that route (or every
  route of the list without an interface): **assumed**. `show rc ip host` rows are
  `{domain, address}`, the catalog's argument names (**assumed**: no captured router had a
  static record). A fresh router has none of these members.

- Speed limits, multicast and IPv6 subnets (**captured: KN-1811 5.1.10; assumed: other
  models, 4.3, 5.0**; the members named as assumed below are the catalog's argument names,
  not captured): `show rc ip traffic-shape` has `host[]` rows `{mac, rate}` with `rate` a
  number (captured) and `unknown-host` `{rate}` once the limit is set (an empty object while
  it is not: captured; `rate` assumed); `asymmetric` (the upload rate) and `schedule` are
  members a row has only when its line gave them (assumed). `show rc interface` keeps a
  segment's limit as `traffic-shape.rate` **text** (captured) with the same two members
  (assumed) and its IGMP roles as `igmp.upstream|downstream|fork` set to `true` (captured:
  `upstream`, `downstream`; `fork` assumed); `show interface` has neither. `show rc mdns` is
  `{reflector: {disable: true}}` while the relay is off (captured) and `{reflector: {enforce:
  true}}` while it is enforced (assumed); `show rc igmp-proxy` is `{}` (captured) with
  `fast-leave: true` and `force: {igmp-v1|igmp-v2: true}` once set (assumed); `show rc pppoe
  pass` is `{}` (captured) and `{through: {wan-iface, lan-iface}}` once a pair is set
  (assumed: one pair, the catalog's `multiple_input` is false); `show rc ipv6 subnet` is a map
  keyed by subnet name of `{bind, mode: {<mode>: true}, number (text), prefix: {length
  (number), delegate (number, assumed)}, dns-server (assumed)}` (captured except the two
  assumed members); `show ipv6 subnets` is `{subnet: {<name>: {interface, prefixes[{global,
  interface, prefix, preferred-lifetime, valid-lifetime}]}}}` (captured, read by no kcc
  domain). `show rc dns-proxy` lists `filter.assign.<host|interface>.<profile|preset>[]` rows
  `{host|interface, profile|preset}` (captured for host presets; the interface rows are
  **assumed** alike). The lines are `ip traffic-shape host <mac> rate <n> [asymmetric <n>]
  [schedule <name>]` (replaces the row of the same MAC), `ip traffic-shape unknown-host rate
  <n> [asymmetric <n>]`, `interface <name> traffic-shape rate <n> ...`, `mdns reflector
  disable|enforce`, `igmp-proxy fast-leave|force <version>`, `interface <name> igmp <role>`,
  `pppoe pass through <wan> <lan>` (replaces the pair), `ipv6 subnet <name> bind|mode|number|
  prefix length|prefix delegate ...` and `dns-proxy filter assign <host|interface>
  <profile|preset> <key> <name>` (replaces the assignment of the same key); each has the
  `no` form the catalog names (`no ip traffic-shape unknown-host rate`, `no pppoe pass
  through`, `no interface <name> traffic-shape`, `no ipv6 subnet <name>`). Whether a router
  keeps an empty `mdns` or `igmp-proxy` context after its last line is **assumed** (it keeps
  it). A rate of 0 is the router's "not limited" (assumed from the hotspot rows' `rx: 0`).

`show interface bands` and `show system mode` remain absent and return 404. Dynamic AST
projections for hotspot, DHCP bindings, routes, DNS proxy and interfaces layer over these
fixtures; fixture values remain the baseline for unmodified rows and fields.

Mesh answers (**captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**): `show mws member`
answers a bare list whose rows carry the captured keys (`cid`, `known-host`, `mac`, `model`,
`hw_id`, `mode`, `ip`, `fw`, `associations`, `internet-available`, `cloud-agent-state`; no
`online`), and `{}` when there is no member, the answer of a router without extenders;
`mws acquire <candidate>` adds such a row whose `cid` is the candidate (assumed, not
captured); `no mws member <id>` drops the member at once, fixture rows included (assumed; the
manual says it is left pending a factory reset, and the simulator remembers it with a
`mws removed-member <id>` line a real router never prints); `show mws associations` answers
`{}` when there are none. Custom DNS filter profiles are the `show rc dns-proxy filter
profile` object keyed by name, each `{intercept: {enable: true}}` (**captured:
KeeneticOS 5.2.2**; `description` and the other lines assumed), and `no dns-proxy filter
profile <name>` removes the profile with its description. KeeneticOS 5.2.2 kept a removed
profile in that list, in `show sc` too, for at least 16 minutes, with no line of it in the
configuration text (**captured**); `FakeRouterBuilder::keeps_removed_filter_profiles` does
the same. The fake answers that list only to a request naming the node (`{}` when there is
none) and leaves it out of a `show rc dns-proxy` answer. That is a strict simulation, not an
observed fact: it is **not proven** that the router omits a non-empty child from a parent
answer (21 other parent/child pairs answered identically on the router; only empty children
were omitted). kcc asks the exact node because the router's own web page asks it so.

Dynamic DNS (**captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**): `show rc dyndns`
answers `{"profile": {<name>: {...}}}`, an object keyed by profile name that holds only the
options the profile has (the capture's one profile holds only `send-address: true`); the
members of `type`, `domain`, `username` and `url` (text), `password` (a stored-credential
marker, projected as `{"ns3": ...}`) and `update-interval` (`{days, hours, minutes,
seconds}`) are **assumed** from the CLI words that set them, and kcc reads the interval also
as a number of seconds. `show dyndns` is a list with one row per profile of `profile`, `type`
(`""` while the profile has no service), `domain`, `status`, `message`, `status6`,
`message6` and `regtime`, all text (**captured** keys; the values are synthetic: the
fake always reports `ok` and `updated`, since no update runs). `show dyndns updaters` is
`{"updater": [{type, url, api}]}` with the twelve service types of a 5.1.10 router
(**captured** keys and types, synthetic addresses and templates). `dyndns profile <name>
<option> ...` creates the profile with its first option (**assumed**: the real router may
also take the context line alone), `no dyndns profile <name>` removes it with its options,
`no dyndns profile <name> <option>` clears one; `password` is stored as an `ns3` payload.
The printed form of `update-interval` is **assumed** (`update-interval D days H hours M
minutes S seconds`, the manual's words).

Wireless access lists (**captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**):
`show rc interface` holds `mac.access-list.type` (`none`, `permit` or `deny`) on every
Bridge and access point, and `mac.access-list.address` (a list of MAC texts in the router's
spelling, lowercase in the capture) on an interface that has entries; the fake projects both
from `interface <name> mac access-list type|address ...` and keeps the type while the
addresses change, as the capture's `none` with 146 addresses shows. `no interface <name> mac
access-list address <mac>` removes that one address.

## CLI configuration files and parser

- A silent-no-op entry equal to a full CLI command intercepts special handlers
  too, including native fail-safe commands. The existing `parse` entry retains
  its ordinary-command scope. **assumed fault injection**, added for task 67.
- Named crypto-map virtual-IP enable/range/DNS fields project from the map context.
  This task 67 projection is **assumed**, not a hardware capture.
- Mesh acquisition adds a member whose `cid` is the candidate to fresh `show mws member`
  responses (see the mesh answers above). **assumed**, no hardware capture of an
  acquisition.
- Structured NTP server/master/sync-period writes update the mutable AST and
  `show rc ntp`; silent-no-op injection targets `ntp`, not `parse`. **assumed**.
- VPN/SSTP/OpenConnect server interface, pool and DNS settings, OpenConnect routes
  and WireGuard server interface bindings project from mutable CLI state. These
  task 67 projections are **assumed**, not hardware captures.
- A VPN, SSTP or OpenConnect server, the WireGuard server and `crypto` without a configured
  line are absent from `show rc` (the not-found status above); the SSTP server node carries
  `lcp {echo {count, interval}}` and `config {camouflage, enable, interface, multi-login,
  nat, pool-size, pool-start, session-preempt, users}` with the pool as text. **captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**.
  The `lcp` values, the `config` flags (from `sstp-server <flag>` lines) and an empty
  `users` map are assumed on every model. All three servers answer `interface` as a string and
  `pool-range.size` as text. **captured: KN-1811 5.1.10 (SSTP), NC-1812 5.2.2 (SSTP,
  OpenConnect); assumed: the VPN server, other models, 4.3, 5.0**.
- KeenDNS booked names, HTTP proxy contexts/upstreams and cloud security levels
  project from running CLI state. Dropping a name removes its booking. These task
  67 projections are **assumed**, not hardware captures.
- WAN CLI address, DHCP, identity, connect-via, priority, MTU and default-route
  settings project under `show rc interface` from mutable interface leaves.
  Default-route is false when absent. **assumed**, added for task 67.
- `show rc system log` projects configured servers, suppressed identifiers and the
  reduction flag from mutable CLI state. **assumed**, added for task 67.
- `ip hotspot default-policy <selection>` replaces the configured default;
  `ip hotspot policy <interface> <selection>` replaces only that interface's policy.
  `show rc ip hotspot` projects `default-policy` and the interface-keyed `policy`
  object from the mutable AST. **assumed**, added for task 67; no hardware capture.
- `show rc schedule` projects an object keyed by schedule name, each entry with its
  `description` and an `action` list of `{action, min, hour, dow}` strings copied from the
  configuration words; `show schedule` answers an object keyed by schedule name whose
  `action` rows carry `type`, `time` (`HH:MM`), `dow` and `left` (the seed's fixture
  schedule plus one row per configured action, `dow` the configured text and `left` 0).
  `show schedule` is **captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0** (the
  configured-row values are assumed); it carries no `description`. `show rc schedule` is
  **captured: KN-1811 5.1.10 (in its `GET /rci/` answer; the capture has no `show rc
  schedule` item); assumed: other models, 4.3, 5.0**.
- `show rc user` projects an object keyed by login name, each entry with its `tag` list
  (empty when none: **assumed**) and `password` as `{md5: {hash}, nt: {hash}}` (KeeneticOS
  5.2.2 answers no `password` member, captured on NC-1812; the fake keeps it on every
  firmware);
  `show rc service` projects an object of each configured `service <name>` line to `true`
  (a service that is not configured, a disabled one included, is absent: **assumed**).
  `show ndns` answers `name` (the label), `domain`,
  `booked` as text (the label when booked), `updated`, `access`, `address` and `ttp`, and
  no `status`. **captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**
- Management listener `show rc ip http|ssh|telnet` fields are projected from the
  mutable CLI AST: numeric ports, security levels and HTTP SSL enable/redirect/port.
  Absent SSL enable and redirect commands project false. **assumed**, not captured
  from hardware; added for task 67 fresh read-back verification.
- The JSON settings tree and CLI configuration ASTs are deliberately independent stores.
  A write to one does not propagate to the other. Tests must not infer propagation.
- `show rc ip policy` projects each policy context of the running configuration AST as one
  object keyed by policy name: `description`, `permit` rows `{enabled, interface, no}` and
  `rate-limit` rows `{interface, input|output: {auto}|{rate}}`. **captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**. A permit's `order` member, `multipath`/`standalone`
  as `true` and `route` rows in the field names of `show rc ip route` are **assumed** (not
  in the capture).
- `access-list <name> rule <index> disable|description <text>|schedule <name>` sets a
  property of the rule at position `index` (from 0 among the list's permit and deny rules)
  and stores it as a line under that rule: `<action> disable`, then `<action> description
  <text>`, then `<action> schedule <name>` (the `no` form removes that line only);
  `access-list <name> auto-delete` closes the list. `rule <index> order <new-index>` moves
  the rule with its property lines instead of storing a line, and removing a rule removes
  them too; an unknown list or an out-of-range position changes nothing. The running
  configuration shows these lines, and `show rc access-list` answers one flat list of rows:
  each rule a row of its own fields as text (`acl`, an opaque 32-hex-digit `index`,
  `action`, `protocol`, `source`, `source-mask`, `destination`, `destination-mask`,
  `dst-port-operator` `eq` or `range`, `destination-port`, `destination-end-port`) with
  `description` and `disable: true`, and a `{acl, auto-delete: true}` row closing the list.
  **captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**. The `deny` spelling of a
  property line, the place of the `schedule` line, the `schedule` and source port members,
  how the router derives `index` (the simulator hashes the list name and the rule's words)
  and the 0-based `rule <index>` position (R-CLI documentation 3.3.4) are **assumed**.
- `ipv6 access-list <name> permit|deny ...` stores its rules on every profile (the CLI
  engine does not consult the catalog), without the property lines of `access-list`.
  **assumed**
- `interface <name> ipv6 access-group <list> <in|out>` is stored as the line sent, one line per
  list and direction, and projected like the IPv4 binding (`ipv6.access-group` of the interface
  in `show rc interface`). **assumed**. The planners read IPv6 lists, bindings and pinholes from
  the running configuration's words, not from a `show rc` row shape: the real KN-1811 5.1.10
  answers `{}` for `show rc ipv6 access-list` and `[]` for `show rc ipv6 static`, so no row shape
  is known (**captured: empty answers only**).
- `ipv6 static [<protocol>] [<interface>] <mac> [<port> [through <end-port>]]` is stored as the
  line sent; a line replaces one that begins with its words and `no ipv6 static ...` removes
  every line that begins with its words (the rule of `ip static`). `ipv6 static rule <n>
  disable|schedule <name>` is stored as a line and sets a property of the n-th row. All
  **assumed**; the pinhole planner refuses a removal another row extends for that reason.
- `show upnp pinhole` answers the fixture `real-5.1.10/show-upnp-pinhole.json` (**captured
  shape, synthetic values**: an `entry` list of `address`, `bytes`, `description`, `index`,
  `interface`, `packets`, `policy`, `port` and `protocol`) or 404 without a fixture; a router
  with none answers `{}` (**captured**).
- Every profile seeds running and startup `kcc-config` ASTs from
  `fixtures/<hw_id>/startup-config.txt`. Seed addresses are documentation ranges.
- `GET /ci/running-config.txt` and `GET /ci/startup-config.txt` print canonical AST text in
  the shape of a real router's file (**captured: KN-1811 5.1.10 (line endings, header lines
  and checksum rule); assumed: other models, 4.3, 5.0**): CRLF line endings with no bare LF
  and a final CRLF; six leading `! $$$ ` header lines in the order `Agent`, `Last change`,
  `Md5 checksum`, `Model`, `Username`, `Version`; and an `Md5 checksum` that is the
  lowercase MD5 of the exact bytes after the header lines, CRLF kept. The text, the header
  and the digest are recomputed at every read, so a simulated change moves the digest. The
  `Last change` time is a fixed synthetic one, the `Model` value is the hardware id, and
  the other models and firmware lines send the same shape only by assumption.
  `kcc_testkit::saved_config` builds the same file for tests (`real_shape`, `reseal`,
  `committed`), so no test needs a committed copy whose digest could drift. An uploaded
  file is parsed and printed again, so a raw restore verifies only a file the router would
  have printed itself.
- Root `POST {"parse":"<full-path line>"}` mutates only running config. Supported
  stand-in catalog commands cover interface creation/removal, description and IP address,
  save/reboot, fail-safe, components, and tools used by this simulator. Unknown commands
  return code `7405600` and leave the AST byte-identical. This command-existence check is
  temporary until `kcc-catalog` exposes its generated catalog at runtime.
- RCI writes for `system hostname`, `system description` and `system clock timezone`
  update the settings tree, running CLI AST, matching `show system` or `show clock date`
  projection, and the `show last-change` checksum together. **assumed (R-CLI catalog and
  R-RCI projection shape, not live-verified)**.
- `parse` accepting `authentication password ns3 <blob>` is **assumed (R-CLI
  documentation, not live-verified - see `spikes/live-router/RESULT.md`)**. The AST parser
  itself accepts typed NS3 tokens; the simulator catalog stand-in does not yet expose that
  command.

## Fail-safe and last change

All semantics in this section are **assumed (R-CLI documentation, not live-verified - see
`spikes/live-router/RESULT.md`)** because live probes 7 and 7b were not run:

- `timer reboot 60..86400` arms; `keep-alive` restarts the full period.
- `no ... fail-safe timer` disarms while leaving unsaved running changes intact.
- `commit` copies running to startup and disarms; `rollback` restores startup and simulates
  reboot.
- Injectable-clock expiry restores startup, disarms, and drops every session. The next use
  of an old cookie is 401.
- `show last-change` returns agent, user, running checksum and a `fail-safe` object. It has
  no top-level `unsaved`: real routers send none (**captured**, KN-1811 5.1.10 and NC-1812
  5.2.2). Whether the configuration is saved shows only in the two configuration files.

## Uploads, processes and injected faults

- `Handle::max_concurrent()` reports the peak number of simultaneously handled HTTP
  requests since that fake router started, including authentication, background requests,
  and injected latency. A cancellation-safe guard decrements the active count on handler
  exit. This is server-side test instrumentation, not a firmware behavior assumption.

- `PUT /fui/startup-config.txt` parses and replaces startup config; running changes only
  after `system reboot`. **assumed (R-RCI/R-FORUM-UPLOAD documentation, not live-verified).**
- Background commands follow the session continuation by default (**captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**, items `tools-ping`,
  `show-log-stream`, `components-list`): the POST answers the
  first output chunk with `"continued": true` and no process id, each `GET` of the same
  resource without a query in the same session answers the next chunk, and the last chunk
  has no `continued`. A second POST restarts the command; signing the session out ends it.
  `tools *` chunks are `{"message": [<output lines>], "continued": true}` (one line per
  chunk, two in the last, which has no `continued`); the `show log` stream (`once: false`)
  answers `{"continued": true, "log": {<new records>}}` every time; `components list`
  answers one `{"continued": true}` and then the list. `mws log` answers like `tools *`
  (**assumed**: not captured).
- `FakeRouter::builder(..).process_ids(true)` keeps the earlier process-id mode for the same
  commands: the POST returns a per-instance process id and running state, `GET ?id=` polls
  it (`continued` three times, then a final `reply`), and `DELETE ?id=` stops it. This mode
  is **assumed (R-CLI documentation, not live-verified - see
  `spikes/live-router/RESULT.md`)**.
- `components list` answers its list in the captured shape (**captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**,
  item `components-list`): an object with `changelog`,
  `component`, `firmware`, `group`, `local` and `sandbox`, whose `component` is an object
  keyed by component name; each entry has the offered `version`, `queued`, `group`, `size`
  and `order`, and `installed` (the installed version, text) only when installed. Which
  components are `queued` is **assumed**: installed and staged-for-installation components
  are, components staged for removal are not. `show components list` and
  `show components pending` answer 404 by GET and POST (**captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**: not found). A
  `components/list` show fixture replaces the list the command answers.
- `components preview` answers `{"preview": {"size": <number>}}` (**captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**: the
  number is the kind the real router sent kcc with nothing staged, seen on hardware; the
  capture itself held decimal text, which kcc also reads); with staged changes it adds `install` and `remove` lists of names (**assumed**:
  not captured).
- `components install <name>` and `components remove <name>` stage additions/removals,
  visible through `components preview` and `components list`. `components commit`
  clears every session immediately and opens a five-second temporary-unreachable window:
  every HTTP request receives 503 until the injectable `Clock` reaches the deadline. The
  first request after expiry atomically applies the staged set, bumps the final firmware
  title/release build (`5.1.3` -> `5.1.4`, `5.01.C.3.0-0` -> `5.01.C.4.0-0`), and updates
  `show version` `ndw.components`. **assumed (R-CLI documentation, not live-verified).**
- `components check-update [force]` is unknown to the fake unless
  `FakeRouter::with_firmware_update` opts in. Then the parser answers a `message` status
  plus `"available": true, "version": "<title>"` (`FirmwareUpdate::Available`) or
  `"available": false` (`FirmwareUpdate::Current`) and changes nothing. **assumed (answer
  shape not live-verified; the catalog marks the command as an action that changes no
  settings).**
- `FaultInjection` is per fake-router instance: acknowledged silent no-op paths, HTTP 500
  after N requests, latency, session drop after N requests, and refusal to disable
  management `Bridge0`. No mutable state is shared between separately built instances.
- `FaultInjection::fail_parse_matching(substring, times)` rejects only the next `times`
  matching parser lines with an RCI error status before mutation; unrelated and later
  parser requests succeed. **assumed**
- `FaultInjection::fail_safe_arm_noop(true)` answers `system configuration fail-safe timer
  reboot <s>` with `fail-safe armed.` but leaves the timer off, so `show last-change` keeps
  `fail-safe.active: false`. **assumed (models a router that acknowledges without arming)**
- `system country <code>` (parser) and `POST /rci/system/country` are applied to running and
  startup configuration at once: no save is needed, the two stay as alike as before, and
  fail-safe expiry or rollback cannot undo it. **assumed (R-CLI documentation "permanently
  stored", not live-verified: live probe 9 was not run)**
- `FaultInjection::route_wipe_on_remove(true)` makes the next single-route `no ip route` or
  `no ipv6 route` remove every running static route in that address family and return
  `cleared all routes.`; the fault then disarms. **assumed (simulates the R-MCP2 incident)**
- `FaultInjection::forward_wipe_on_remove(true)` makes the next `no ip static` removal remove
  every running port forward (not only the row it names) and return `cleared all rules.`; the
  fault then disarms. **assumed (a router whose removal clears more than it names; no
  `no ip static` has run on hardware)**
- `FaultInjection::show_requires_post(path)` answers `GET /rci/<path>` for that show
  resource (for example `show/clock/date`) with 404 and an empty body, while
  `POST /rci/<path>` answers as usual. **assumed fault injection** (models a router that
  serves a show resource only by POST; lets tests tell the client's POST fallback for show
  commands from a plain GET). `FaultInjection::show_get_not_allowed(path)` does the same with
  405 Method Not Allowed. The POST of a show resource reads its string body members as the
  query (`{"name": "x"}` selects like `?name=x`). **assumed fault injection**
- `FaultInjection::short_batch_reply()` answers every root batch (`POST /rci/` with an array)
  with one answer fewer than it had items; every item is still applied. **assumed fault
  injection** (models a router reply that cannot be matched item by item)
- `Handle::request_log()` records method, path, sorted query pairs, and the root parser
  lines of each request. The fault middleware logs a request on arrival and tags it with its
  record index, and the root handler attaches every `parse` line of the body to that record
  (`RequestRecord::commands`, in body order, a batch item refused by fault injection
  included), so batch lines are never collapsed and overlapping requests never swap lines.
  `RequestRecord::command` is the last line of the request. A line containing a password or
  key command field (` password `, `private-key`, `preshared-key`, `wpa-psk`,
  `xauth-password`, `obfs-key`, `ike key`) is kept as `None`; headers, cookies,
  authorization values, and other request bodies are never retained.
  `settings_snapshot`, `running_config_text`, and `startup_config_text` expose independent
  store snapshots for workflow assertions. **assumed test observability API**

## Other assumed protocol details

- Imported WireGuard private keys and peer preshared keys are encoded as NS3 before
  insertion into the running AST; `show interface` reports presence only. Omitting
  the private key retains the existing router-generation simulation. **assumed
  (documentation-derived, not verified against hardware)**.
- Replaying an already encoded WireGuard secret preserves its NS3 token. The
  parser also accepts the catalog's name-only `ip dhcp host <host>` form as a
  stored declaration. Both extensions are **assumed**, exercised by the migration
  matrix rather than verified against hardware.
- Interface IPsec PSKs, named IKE keys, and IPsec profile PSKs/XAuth passwords
  use NS3 storage in the fake. IKE identity selectors remain non-secret arguments;
  replacement uses the key name. These CLI shapes and storage choices are **assumed**.
- A plaintext Wi-Fi `authentication wpa-psk|password`, PPP `authentication password`,
  WireGuard key, IPsec PSK, XAuth password or named IKE key sent by parser is NS3-encoded
  by the fake itself (with the unsalted `kcc_config::ns3::encode`) before it reaches the
  running configuration, as the router is expected to do. **assumed** (not
  hardware-verified)
- `user <name> password plain <password>` is stored as `password md5 <md5hex(password)>`,
  the lowercase MD5 of the bare password. This is **assumed**, and inconsistent with the
  fake's own authentication, which checks the realm-bound HA1
  `md5hex(login:realm:password)`. The `plain` write itself updates authentication with the
  HA1, and a `password md5 <hex>` line sets the HA1 to `<hex>`, so replaying the stored line
  (for example from a saved configuration) leaves an account whose password no longer signs
  in on the fake.

- `show log` is POST-only. Without `once` (the router's default is `false`) it is the
  continued stream above; with `once: true` it answers the newest `max-lines` records at
  once as `{"log": {"<id>": {"id", "ident", "timestamp", "message": {"label", "level",
  "message"}}}}`, and a log nobody wrote to answers the records of
  `fixtures/KN-1811/real-5.1.10/show-log.json` (**captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**). Records a test or the simulated Entware installer writes keep the
  shape they were written with; the installer's first record follows that boot log.
- The simulated Entware installer writes its records in that captured shape: `id`,
  `ident`, a syslog `timestamp` (`Mon D HH:MM:SS`, no year) and `message` with `label`,
  `level` and the text `Opkg::Manager: /opt/etc/init.d/doinstall: ...` (the record shape is
  **captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0**; the installer's lines are assumed). The real installer's `ident` is not in
  the capture: the fake uses `ndm`, and kcc tells installer lines apart by their
  `Opkg::Manager: ` message prefix, never by `ident`.
- POST-only `show ipsec` behavior remains **assumed (R-CLI documentation, not
  live-verified - see `spikes/live-router/RESULT.md`)**.

- Mesh settings: `mws backhaul shutdown`, `mws auto-ap-shutdown` and `mws member <id> update channel <channel>` (and their `no` forms) live in the running configuration like any other line; `show rc mws` answers each of the keys `backhaul`, `auto-ap-shutdown` and `member` alone (two or more sub-keys in one item is HTTP 500, as on the router), and `components auto-update channel|schedule|disable` likewise. The `shutdown` member of `backhaul` and the `schedule` member are **assumed** (the captured `backhaul` object was empty). `show mws log` without a fixture answers `{"log": {}}` (a router with no client moves); a test seeds records with `continued_fixture("show/mws/log", ...)`. **captured: KN-1811 5.1.10 (log shape); assumed: the rest**
- `ip http proxy <name>` entries are `{auth, domain.ndns, security-level.public, ssl.redirect, upstream.{proto, upstream, port: text}}` (**captured: KN-1811 5.1.10**); the fake keeps `security-level private|public` and `auth` as lines and projects them into that shape (the writes are **assumed** from the manual); `ip http proxy <name> upstream <proto> <host> <port>`, `ssl redirect` and `domain ndns` keep their own line under the entry and `no ...` removes it, `no ip http proxy <name>` removes every line of the entry, and a router with no entry answers `show rc ip http proxy` as an empty object (**assumed**; the real answer for the last entry is not captured). `ndns book-name <name> <domain> <hex>` consumes the code and keeps the booking without it (request records hold no line with a hexadecimal fifth word); `ndns get-update` answers `{"message": "transfer code: <hex>"}` with the code from `FaultInjection::transfer_code` or a fixed synthetic one (**assumed**: the real command and reply are not captured).
- `dns-proxy filter assign host preset|profile <mac> <name>` rows project into `filter.assign.host.preset[]|profile[]` as `{host, preset|profile}`: the `preset` shape is **captured**, the `profile` rows are **assumed**. A removal names the row key words without the value.
- `show ipv6 conntrack` answers the fixture's `{"ipv6": "<text>"}` (**captured shape, synthetic values**), `show ip conntrack` `{"ip": "<text>"}` (**assumed**) and neither answers without a fixture (404). `components list-sandboxes`, sent as a parser line, answers the fixture or `[{"name": "stable", "version": "5.1.10"}, {"name": "preview", "version": "5.1.11"}]` as its answer (**assumed**).

## Account passwords a router does not report

`FakeRouter::builder(..).hides_user_passwords()` (**captured: KN-1811 5.2.2**, 5 accounts):
the running and startup configurations hold only the `tag` lines of an account and
`show rc user` answers no `password`, while `user <name> password plain <text>` is still
accepted and the account signs in with it. Without it (5.1.10) both report the hashes.

## Not simulated yet

ndw4, token and digest auth, and full `show log` streams.

## System options (captured: KN-1811 5.1.10; assumed: other models, 4.3, 5.0)

The system option lines of the CLI engine (`cli_engine/option_rules.rs`: `system caption`,
`system zram [size]`, `cloud webui cdn`, `ppe <engine>`, `ip conntrack ...`, `system led`,
`system button`, `system set` and `system usb`, and `speed`, `duplex` and `flowcontrol` under
an interface) replace the earlier line of the same setting and are removed by their `no` form.
Their projections (`projection/options.rs`, `projection/interface.rs`) are:

| Resource | Shape | Status |
| --- | --- | --- |
| `show rc system caption` | `{template}` | captured |
| `show system caption` | `{template, value}` (a synthetic caption text) | captured |
| `show rc system zram` | `{}`; a sized zRAM adds `size` | `{}` captured, `size` assumed |
| `show system zram` | `{enabled}` | captured |
| `show rc cloud webui cdn` | `{mode}` | captured |
| `show rc ppe` | `[{engine}]` | captured |
| `show rc ip conntrack` | `{max-entries, lockout: {disable, duration, threshold: {public}}, sweep: {threshold}}` | captured |
| `show ip conntrack lockout` | `{active, enabled, max-size, time-left, usage: {public}}` | captured; `enabled` follows `lockout disable`, `max-size` follows `max-entries` (assumed). A 5.2.2 router answers `usage: {public-count, private-count, total-count}` (captured); the seed keeps the 5.1 shape on every firmware line, a test supplies the 5.2 one |
| `show system mode` | `{active, selected, supported, hw_controlled, hw_locked}` | captured; not seeded (a router that reports no mode is what the fail-safe choice is tested against), a test supplies it |
| `show led bindings`, `show led controls`, `show button bindings`, `show button handlers` | the LED and button maps with a `shutdown` list of power modes; `active_control` and `active_handler` follow the configured lines | captured shapes; the rows are synthetic and model-bound on a real router |
| `show rc system button` | `[{button, action, handler}]` | captured; a removed press (`no: true`) is not simulated |
| `show rc system usb` | `[{port}]`; a cut port adds `power: {shutdown: true}` | `[{port}]` captured, `power` assumed |
| `show rc system set` | `{<name>: {value}}` | captured |
| `show interface` of an Ethernet port | the link state as text (`speed`, `duplex`, `flow-control`, `auto-negotiation`, `eee`) and `link-group: {supported, enabled, group-id, master}` | the member names captured (a real router keys the port rows by their number and holds the name in `id`; the fake keys them by name); a forced `speed` and `duplex` of the fake are assumed |
| `show rc interface` of a port | `speed`, `duplex` as text, `flowcontrol: true`, `switchport: {link-group: true}` | assumed |

The default fixtures give every model the same synthetic maps (three LEDs, three button
presses, two Ethernet ports that can join one link group, one `system set` USB row named
`usb.synthetic_3`); a real router's maps are its own. `show interface ethernet capabilities`
is not simulated: the router refused it in the capture and its answer is unknown.

## Migration scenarios (assumed)

An explicitly empty admin password (`builder.user("admin", "", ...)`) models factory
setup: `/auth` returns 200 without a cookie and reads are available until a successful
`user admin password plain` sets the credential. Password changes update authentication
and invalidate sessions. This behavior is assumed, not hardware-verified.

`FakeRouter::with_migration(migration::Fixture)` enables optional operating-mode replies,
unaccepted DPN/EULA documents and explicit acceptance, NS3 rejection, management movement
between two HTTP Host values, and clock-driven loss after a configuration write. Ordinary
fixtures retain their historical absent mode/agreement endpoints. `omit_fail_safe` removes the
`fail-safe` object from `show last-change`, as a firmware without the native timer reports it. **assumed** Both listeners for an
address transition can serve clones of the same router; the inactive host returns 503.
Expired fail-safe timers are processed before connectivity checks, restoring running
configuration and the original management host. All these semantics are assumed from
documentation (the live probes were not run), not observations of real firmware.

Legacy-firmware fixtures (4.3 and 5.0 derived trees) also carry `cifs master` and `kabinet port`
nodes, which exist only in those catalogs, so raw-tool tests can create and remove a
legacy-only command. These nodes are test fixtures, not observations of real firmware.

## Entware SSH (`entware_ssh`, assumed)

`FakeEntwareSsh` answers only the exec strings of kcc's closed Entware command set: the
`PATH=/opt/bin:/opt/sbin:/bin:/sbin:/usr/bin:/usr/sbin; export PATH; ` prologue followed by
a fixed `opkg` command, `opkg install|remove|upgrade` with one POSIX single-quoted
argument, the init script listing loop, `'/opt/etc/init.d/<name>' <action>`, where `<action>` is one bare
lowercase ASCII word of 1 to 16 characters and nothing else (shell syntax, quotes, a second
word, a newline or an empty action are no template), or one of the two `authorized_keys`
scripts, matched only when the whole text equals the script rebuilt from the router id
(1 to 32 of `[a-z0-9-]`) and key line found in it. The scripts edit the in-memory
`authorized_keys` as their `grep -v ' kcc:<id>$'` and `printf` would: every line not
ending in ` kcc:<id>` is kept and gets a newline, and the add script appends
`<line> kcc:<id>`; file modes are not modelled. Anything
else exits 127 with `sh: <word>: not found` on stderr, as for a program the shell cannot
find. Init script actions follow Entware's `rc.func`
(`Entware/rtndev/master/entware-opt/files/rc.func`, read 2026-11-20): output with its ANSI
colours, `start` 0/8/255, `stop` and `kill` as `check && stop` (1 for a stopped service),
`restart` as `check > /dev/null && stop; start`, `check` 0 `alive.` / 1 `dead.`, usage and
exit 1 for any other action. The `opkg` messages and exit codes (255 for an unknown
package, `No packages removed.` with 0) are assumed, not captured from a router. Faults
(hang, output over 256 KiB, no exit status, connection dropped after N commands) are
injected, not observed behaviour.

- Traffic analyser, IntelliQoS and application filter (**captured: KN-1811 5.1.10; assumed:
  other models, 4.3, 5.0**): `show ntce applications|groups|groupsets|attributes|oses` answer
  one object holding the list under `application`, `group`, `groupset`, `attribute` or `os`
  with rows `{id-num, short, long}` and, for an application or a group, its group and
  groupset (captured; the application table holds thousands of rows, the fixture two);
  `show ntce hosts` answers `host[]` rows `{host{mac, name, ip, ...}, mac, os-id, os-long,
  application[]{id-num, short, long, group-long, rxbytes, txbytes, blocked, ...}}`
  (captured); `show ntce status` has `accounter`, `database` and `event` counters
  (captured); `show ntce filter profile` and `show ntce group-chart` answer `{}` while no
  profile exists and no chart is kept (captured). The router refused `show ntce chart`,
  `group-summary`, `rrd` and `summary` (`Core::Configurator`/`Command::Root`), so the fake
  answers them as the router did and kcc reads none of them. `show rc ntce` has `qos.enable`
  (`true`), `qos.category[]` rows `{category, priority}` with the priority a number,
  `stats.disable` and `memory-watcher` booleans (captured; the router keeps no profile,
  assignment or upstream limit, so `debug`, `filter.profile` as a map keyed by name of
  `{type, description, schedule, enable, application[], group[]}`, `filter.assign.host[]`
  rows `{host, profile}`, `filter.assign.interface[]` rows `{interface, profile}` and
  `upstream.rate-limit` as a map keyed by interface of `{input, output}` (a number or `auto`)
  are **assumed** from the catalog's argument names). The fake answers the node as absent, the
  router's "not found", while no line configures anything under `ntce` (**assumed**: the
  captured router has the node, and what a real router prints for a parent whose last item was
  removed, absent, `{}` or `null`, is not observed; kcc reads all three as empty). The lines are the children of
  one `ntce` context (`qos enable`, `qos category <c> priority <n>`, `stats disable`,
  `memory-watcher`, `debug`, `upstream rate-limit <interface> input|output <rate>|auto`,
  `filter assign host|interface <key> <profile>`, each replacing the row of its key) and a
  context per profile (`ntce filter profile <name>`, whose children `type`, `description`,
  `schedule`, `enable`, `application <x>` and `group <x>` replace by their word and, for a
  rule, by the rule); creating a profile again enters it and keeps its rules, and
  `no ntce filter assign host` without an address removes every client's assignment, as the
  catalog's optional argument says (assumed).

- Keyword filter (`ip hotspot filter`, KeeneticOS 5.2; **assumed: nothing of it is captured**). The
  run-11 capture of a 5.2.2 router lists the `keyword-filter` component but its `show ip hotspot
  filter profile` answered nothing usable (recorded without a file), and its `show rc ip hotspot` holds
  only `auto-register`, `host[]` and `policy[]`. The fake projects `show rc ip hotspot filter` as
  `profile` (a map keyed by name of `{description, object-group, schedule, enable}`),
  `assign.host[]` rows `{host, profile}` and `assign.interface[]` rows `{interface, profile}`, and
  `show rc object-group` also answers `fqdn-keyword` lists like `fqdn` ones. Lines: a context per
  profile (`ip hotspot filter profile <name>`, whose children `description`, `object-group`,
  `schedule` and `enable` replace by their word; creating it again enters it) and one line per
  assignment (`ip hotspot filter assign host|interface <key> <profile>`, replacing the row of its
  key). The component is installed when `show version` lists `keyword-filter` under `ndw.components`.
  The fake has no 5.2 profile: the keyword filter suites answer `show version` as 5.2.2 on the 5.1
  fixture.

- File sharing and media (**captured: KN-1811 5.1.10; assumed: everything the capture lacks**):
  `show rc cifs` answers `{cifs: {automount, permissive}}` with a flag present only while it is
  on, `show cifs` answers `{automount, enabled, map-hidden, permissive}` with four booleans,
  `show rc printer` answers `{printer: {}}` and `show printers` answers `{}` while no printer is
  configured (all captured). `show rc ip http webdav` was **not** captured: its `security-level`
  as the object `{<level>: true}` is **assumed** from the captured `show rc ip http proxy`, as are
  the node's `enable` and `permissive` flags. The fake projects `show rc cifs` and `show cifs` from the
  configuration lines (`enabled` is the `service cifs` line) and the rest in shapes **assumed**
  from the catalog's argument names, because the router keeps no share, directory or other
  setting: `cifs.share` as a map keyed by label of `{mount, description}`, WebDAV's `enable` and
  `permissive` flags, `dlna` as `{port, display-name, directory[]{directory,
  media-type}}`, `torrent` as `{directory, peer-port, rpc-port{port, public}, io-priority}`,
  `udpxy` as `{port, interface}` and `printer` as a map keyed by id of the flags that are on; a
  node the configuration lacks is absent, the router's "not found". The lines are the children of
  one context per family (`cifs`, `ip http webdav`, `dlna`, `torrent`, `udpxy`, and `printer
  <id>` for a printer), each leaf replacing the row of its identity (a setting by its name, a
  share by `share <label>`, a directory by `directory <place>`) and removed by its `no` form
  (assumed: the router's own printing of these contexts). `show printers` answers `{}` unless a
  test plants the printers it lists (assumed: a map keyed by id). The catalog's `absent_on` marks
  DLNA, the torrent client and udpxy as missing on a KN-1811 on 5.1; the fake still accepts their
  lines on that model, so a test of an application the router lacks asserts the planner's refusal,
  not the fake's.
- Telephony (**captured: KN-1811 5.1.10 for `show rc nvox` and `show nvox status|info|fxs|
  fxs-ports|cadences|license`; assumed: everything else**): `show rc nvox` has `call-history.length`,
  `dect.base{encryption, pin, serial, handset-poll-interval{interval}}`, `dect.handset[]` rows
  `{ipui, name, deny-interception, deny-pickup}`, `fxs{country, init-timer{timer}, ...,
  port.<id>{...}}`, `parallel{<key>{<key>}, disable}`, `phone{cadence[], intercom-cadence[],
  paging-cadence[]}`, `phonebook{...}`, `postdial{...}`, `sip.<id>{login, password, domain, proxy,
  codec[], disable, reg-timeout{timeout}, ...}` and `sip-common{...}`; an option with one argument is
  the value when the router names the argument like the option and an object holding it otherwise,
  a switch is a boolean (captured). The fake projects the node from its lines with a table of the
  options whose value is an object (`NESTED`) and the options with several arguments (`PAIRS`):
  the captured members follow the capture, the rest (the handset `profile`, a phone port's
  options beyond the captured ones, the rows of `cadence-rule`, the `sdp` switches as an object)
  are **assumed**. A SIP line, a phone port and a handset are a context each
  (`nvox sip <id>`, `nvox fxs port <id>`, `nvox dect handset <ipui>`), the other families one
  context each (`nvox sip-common`, `nvox fxs`, `nvox dect base`, `nvox call-history`, ...), so a
  line that names one again replaces the row of its option and a `no` line of the context takes
  every line of it; `codec` and `cadence-rule` keep a row per value and `no nvox sip <id> codec`
  takes all of them (assumed: the catalog's `no` form has no argument). A SIP password and the
  DECT PIN are stored encoded and projected as the marker `ns3`. `nvox call-history clear` is
  answered and stores nothing: the fake keeps no call history, so a test serves one with
  `show_fixture("nvox/call-history", ..)` (rows of scalar members, **assumed**, as are
  `nvox/phonebook`, `nvox/handsets` and `nvox/sip-lines`). The node is absent while no line
  configures anything under `nvox`. Assumed about a real router: that a SIP line created with a
  `disable` line does not register, that `no nvox sip <id> disable` enables it, and that
  `count` and `offset` page the call history and the phone book.
- Incoming call filter (**assumed throughout: the owner's router holds none**): `nvox sip <id>
  blacklist <map>` and `whitelist <map>` are one text each, replaced by a later line of the same
  option and taken away by their `no` form (the catalog has it); `show rc nvox` projects the text under
  `sip.<id>.blacklist.map` and `.whitelist.map`, like `digit-map`, and a text that is only digits is
  kept as typed when it has a leading zero. kcc reads the text as numbers separated by `|`. The three
  switches `enable-blacklist`, `enable-whitelist` and `enable-whitelist-phonebook` are booleans.
  `show nvox blacklist <id>` and `whitelist <id>` are not served; the phone book keeps no
  per-contact command in the catalog.
- Tunnel connections (**assumed throughout: no capture of a router with one exists**): an interface
  named by a kind's prefix and digits (`PPTP`, `L2TP`, `SSTP`, `OpenVPN`, `IPIP`, `Gre`, `EoIP`,
  `IPv6in4`) is projected with `type` set to the prefix, `peer` (a string) for a PPP connection,
  `tunnel{source, destination, eoip{id}}` for an IP tunnel, `authentication{identity, password{ns3}}`,
  `connect.via`, `ip.address{address, mask}` and `up: true` once `up` was written; a new interface is
  down. `interface <name> peer <word>`, `tunnel source|destination <word>`, `tunnel eoip id <n>` and
  `tunnel gre keepalive ...` are leaves of the simulator's grammar with one row each, replaced by
  the same line and taken by `no interface <name>` with the rest of the context. The server and the
  far end are kept in clear, as a real router prints them; the request log shows a line of either as
  secret-bearing, like a password. The password is stored encoded and projected as the marker `ns3`.
  `show interface` carries the same members, which is what the interface-read masking is tested
  against.
- Packet capture (`monitor capture interface <name> ...`): **captured**: `show monitor capture
  interface status` answers `monitor.capture.interface.<name>` objects with `id`,
  `capture-file` and a `statistics` object (`started`, `started-at`, `capture-duration`,
  `file` and the byte and frame counters), and `show monitor capture interface` answers `{}`
  on a router without a rule (KN-1811 5.1.10; the fixture holds synthetic values). **Assumed**,
  because no capture of a router with a rule exists: each field of a rule is one line
  (`buffer-size`, `capture-size`, `max-frame-size`, `timeout`, `direction`, `filter`,
  `output-directory` take a value; `promisc-mode`, `rfmon-mode` and `enable` take none) that a
  later line of the same field replaces, `enable` starts the capture and shows as
  `statistics.started` in the status answer (counters stay zero, no frame is ever captured),
  `reset` drops every line of the interface (rule, run and data) and there is no `no` form
  (the catalog has none). The directions are `in`, `out` and `both`. A router with no rule is
  absent from the status answer unless the fixture lists it.
- Cable test and self-test (**assumed**: the owner's router refused both reads): the fake
  accepts `interface <port> cable-diagnostics` as an action that stores nothing and answers
  `show interface cable-diagnostics` and `show self-test` only from a served show fixture
  (`show_fixture("interface/cable-diagnostics", ..)` keyed by port name, as the fake keys every named show answer, and `show_fixture("self-test", ..)`); kcc keeps
  the scalar members of the answer as flat rows, whatever their names.


## Monitoring reads: Wi-Fi charts and client traffic (**assumed: every model and line**)

The run-10 capture of a KN-1811 on 5.1.10 holds none of these answers (the router refused the
reads without arguments), so every shape is **assumed** from the manuals. The reads are root POSTs
that carry their arguments as members of the command's own object (`{"show": {"interface":
{"channels": {"name": <radio>}}}}`). The fake serves them from synthetic show fixtures (`interface/channels`,
`interface/channel-utilization/rrd`, `interface/spectrum/rrd`, `ip/hotspot/rrd`, `ip/hotspot/summary`,
`ip/hotspot/chart`): a series is `{"data": [{"t", "v"}, ...]}` keyed by the radio or client MAC the request
names, a ranking `{"host": [{mac, name, ip, rxbytes, txbytes}, ...]}`, channels a list of
`{number, dfs}` keyed by radio. The attribute, detail, count and channel of a request do not change
the answer. The catalog, not the fake, decides which model has a read: `channel-utilization rrd` and
`spectrum rrd` are absent on KN-1811 5.1 and `show ip hotspot chart` exists only there.
- `show interface` bridge members (captured shape, **assumed link**): a bridge lists `bridge.interface[]`
  rows `{interface, link, inherited}` from its `include` and `inherit` lines (the capture has the
  members and `inherited` as a string; the fake's link is always up and `inherited` names the
  bridge); a bridge the fixture already lists members for keeps the fixture's. The WireGuard `wireguard{public-key, listen-port, status, peer[]}` status node of the
  capture is not projected (the fake carries no tunnel traffic, and the VPN reads join its peers with
  the configured ones): a test that needs it hands the real-shape fixture to `show_fixture`.


## File manager and file permissions (**assumed: every model and line**)

The owner kept `ls`, `more`, `mkdir`, `erase`, `copy` and `access` off a real router: none is a `show`
read, the run-10 capture holds none of them and no live test exists, so every shape is **assumed** from
the catalog (`ls`, `mkdir`, `more`: `directory` or `filename`; `copy`: `source`, `destination`;
`erase`: `filename`; `access`: `directory`, `user`, `mode` among `forbidden`, `inherited`, `read`,
`read/write`, `write`).

- The fake keeps one file system. A path is `<volume>:/<name>/<name>`; it starts with the volume
  `Media0:` holding the directory `docs` (with `readme.txt`) and the file `notes.txt`. A test plants a
  file with `Handle::plant_file(path, text)` (its directories come with it) and reads one back with
  `Handle::file_text` and `Handle::file_listed`.
- `ls` is `POST /rci/ls` with `{"directory": <path>}`; the answer is `{"entry": [{"name", "type",
  "size"}]}` (`type` `file` or `directory`, `size` for a file, no `entry` for an empty directory) or an
  error status for a directory it does not hold. `more` is `POST /rci/more` with `{"filename": <path>}`
  and answers `{"text": ...}`. Both are logged in the request log under their own path.
- `mkdir`, `erase` and `copy` are parser lines. `mkdir` needs the parent directory and refuses a name that
  exists; `erase` removes a file or an empty directory and refuses a full one; `copy` needs a file source
  and a directory that holds the destination, refuses a directory as destination and replaces a file there.
  A router set to acknowledge parser lines without applying them (`silent_noop_path("parse")`) skips them too.
- `access <directory> <user> <mode>` is a configuration line (a row is named by directory and user, and
  a later mode replaces the earlier one; `no access <directory> <user>` removes it) and `show rc access`
  is a list of `{"directory", "user", "mode"}`, absent while no row is configured.

## Wi-Fi uplink: a station connected to a provider (**captured: the stations; assumed: the rest**)

**Captured** (the run-10 capture of a KN-1811 on 5.1.10): two stations, `show interface` rows of
type `WifiStation` and `show rc interface` nodes holding `encryption`, `ip`, `security-level` and
`standby` while they are unconfigured; the real running configuration prints them down. **Assumed**:
a configured station carries the members of an access point (`ssid` as text, `authentication`
with `wpa-psk` stored as `ns3`, `up` as `true`) and its security as one `true` member of
`encryption` per word (`wpa2`, `wpa3`, `owe`); no capture holds a configured station. The fake
projects them from the interface leaves, types an interface named `...WifiStation<n>` as
`WifiStation`, and accepts `interface <station> wps button receive|send` as an action that stores
nothing. `show interface wps status` is served from the synthetic show fixture
`interface/wps/status`, keyed by station, as `{"status": "idle"}`: the capture holds only the
router's refusal of the read without a station, so the answer is **assumed**. The catalog has no
command to scan for networks from a station (`interface <station> scan`), so the fake has none and
kcc offers none.

## Lockout policies and the configuration backup (**captured: the counters and the status; assumed: the rest**)

**Captured** (the run-11 capture of a NC-1812 on 5.2.2): `show ip http|ssh|telnet lockout-policy` answer the
four counters `{current-blocked, current-quarantine, total-blocked, total-blocked-per-hour}` (the fake serves
them from synthetic show fixtures, every number 0) and the FTP and VPN server reads answered `not-found`, so
the fake has no fixture for them; `show system backup status` answers `{password-set, state}` with the state
`NO_CONFIGURATION`. **Assumed**: the configured policy is a flat configuration line `ip <service>
lockout-policy <threshold> <duration> <window>` (`vpn-server lockout-policy ...` for the VPN server), a later
line replacing the earlier one and `no ...` removing it (the catalog's positional set form; no capture holds a
configured policy); the three numbers are failed sign-ins, minutes of lockout and minutes of observation (the CLI manual of the 5.1 line; 5.2 assumed to agree). The fake keeps no range of its own; kcc's planner refuses the manual's ranges before sending. `lockout-policy 0` is the manual's return to the router's default: the fake removes the policy line for it (assumed: the default is not printed as a line), and the `no ...` form, which the manual says disables detection, is modelled the same way (the fake has no disabled state). The
backup password is the line `system backup password set <password>` (stored as `ns3`, `no ...` removes it) and
`show system backup status` derives `password-set` from it. A restored configuration is a test seam
(`Handle::restore_backup(state)`) that makes the status report that state; `system backup reset` ends it and
`system backup commit` ends it and restarts the router, and both refuse when nothing is restored. `copy
flash:/backup <destination>` writes a new file with a synthetic image to an existing directory and refuses an
existing name; it needs no password in the fake (the domain checks the status first). A router set to
acknowledge parser lines without applying them (`silent_noop_path("parse")`) skips every one of these lines.

## VRRP tracking objects and policy routes by domain list (**assumed: every model and line**)

- The fake does not run a 5.2 firmware line; a test reports 5.2 through its `show version` fixture, which selects the 5.2 catalog. The run-11 capture (KeeneticOS 5.2.2) answered `show rc track` and `show track object` with an empty object, and `show rc ip policy` without a `dns-proxy` member, so every shape below is **assumed**.
- `track ip-routing <id> interface <name>` and `track list-boolean <id> <composition>` are keyed by kind and id: an addition replaces the line of the same kind and id, `no track <kind> <id>` removes it. Removing an object does not remove the attachments that name it (whether a router does is unknown). `show rc track` answers a map keyed by id of `{"ip-routing": {"interface"}}` or `{"list-boolean": {"composition"}}`, and no `track` node while there is none; `show track object` answers a map keyed by id of `{id, type, state}`, the state always `up`.
- `interface <name> vrrp group <g> [track <id> decrement <n> | <setting> ...]` is kept in the interface's context: the group's own line, one line per setting and one per tracked object (a second line for the same object replaces its decrement); `no ... vrrp group <g>` removes every line of the group, `no ... track <id>` the one object. `show rc interface` gets a `vrrp.group` list of `{group, track: [{track, decrement}]}` rows (numbers as JSON numbers).
- `ip policy <name> dns-proxy route object-group <group> [<gateway>] [<interface>] [auto] [reject]` is kept in the policy's context and keyed like the global `dns-proxy route` (the list and the interface): an addition replaces the route of the same key, a removal naming an interface removes that route only. `show rc ip policy` gets a `dns-proxy.route` list with the rows of the global `dns-proxy.route` (`group`, `gateway`, `interface`, `auto`, `reject`, `comment`, `index`).

## KeeneticOS 5.2: xDSL statistics and the WireGuard server (**assumed**)

- `show interface <name> dsl stats` (5.2): **assumed**. The owner's router has no DSL port, the run-11
  capture holds no such read, and the catalog lists the command (source: release notes) with only its
  interface argument. The shape kcc decodes is the brief's `{"ds": {fec, crc, hec, es, ses, uas}, "us":
  {..}}`, each counter a number or its decimal text. The fake serves it from a show fixture
  (`show_fixture("interface/dsl/stats", ..)` keyed by interface name, as the fake keys every named
  show answer); it projects none by itself, and no model of the fake has a DSL port. The fake's
  profiles speak the 4.3, 5.0 and 5.1 catalogs, which lack the command (a read the catalog does not
  have is refused before a request); the 5.2 tests build a context with the 5.2 catalog over the 5.1 fake.
- WireGuard server listen port and peer routing (5.2): the capture's `show rc interface` WireGuard rows
  are **captured** (`wireguard.listen-port.port`, `wireguard.peer[]` with `key`, `comment`, `endpoint`,
  `keepalive-interval`, `preshared-key` and `allow-ips` rows `{address, mask}`; the IPv4 default range is
  `0.0.0.0 0.0.0.0`). `show rc wireguard-server` is **assumed**: the router did not answer (the
  component is absent), so `interface: [{interface: <name>}]` is the shape the existing server read
  already uses. The 5.2 "routing mode" has no catalog command: kcc derives all traffic from the IPv4
  default range among a peer's allowed ranges and writes it with the catalog's `allow-ips`; this
  derivation is **assumed**. The fake keeps no tunnel status: a test hands the `show interface` rows
  (`wireguard.listen-port` as a number, `wireguard.peer[]`) to `show_fixture("interface", ..)` and
  configures the lines; the listen port and the allowed ranges read back from the running configuration.

## PPPoE Host-Uniq and profile imports (KeeneticOS 5.2; **assumed**)

No capture holds either line: the run-11 capture of a KN-1811-class router on 5.2.2 has the PPPoE,
Wireguard and OpenVPN rows of `show rc interface`, but no `host-uniq` member and no import. Both
shapes are **assumed**, from the 5.2 catalog's own words.

- `interface <name> pppoe host-uniq <hex>` is a configuration line (a later value replaces the earlier
  one; `no interface <name> pppoe host-uniq` removes it) and `show rc interface` carries it as the
  string member `interface.<name>.pppoe.host-uniq`, absent while none is set. The fake does not check
  the digits: kcc does.
- `interface <name> openvpn import <url>` and `interface <name> wireguard import <url>` are actions: the
  router makes `interface <name>` anew from the profile, down, replacing every line of an interface of
  that name. The fake keeps nothing of the URL. An imported OpenVPN interface has no configuration line
  but its context (it is typed by its name, `OpenVPN<n>`); an imported WireGuard one holds
  `wireguard listen-port 51820`, which types it `Wireguard`. A refused import is injected with
  `fail_parse_matching("import", n)`, whose message (`parse_failure_message`) a test may make name the
  URL, as a router that echoes it would.

## On-demand connections (`standby`)

**Captured** (KN-1811, 5.1.10, two unconfigured Wireless ISP stations): `show rc interface` carries
`standby` as `{"enable": true, "timeout": {"seconds": <number>}}`, the number being the default 600.
**Assumed** for every other interface: `interface <name> standby enable` adds `standby.enable: true`,
`standby timeout <n>` adds `standby.timeout.seconds`, each `no` form removes its member, and nothing
is listed for an interface with neither line.
