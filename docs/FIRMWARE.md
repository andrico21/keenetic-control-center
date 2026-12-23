# Supported firmware

kcc talks to KeeneticOS and NetcrazeOS routers through the RCI HTTP API. Every firmware
line has a support tier, which the Web UI shows on the router dashboard and `kcc info`
prints.

| Firmware line | Tier | Catalog | Live evidence |
|---|---|---|---|
| 5.2 | `documentation-based` | 5.2 | not applicable |
| 5.1 | `hardware-verified` | 5.1 | live verification not yet run |
| 5.0 | `documentation-based` | 5.0 | not applicable |
| 4.3 LTS | `documentation-based` | 4.3 | not applicable |
| Older than 4.3 | `unsupported` | none | not applicable |

- **`hardware-verified`** lines are listed in `HARDWARE_VERIFIED` in
  `crates/kcc-rci/src/capabilities.rs`; a test checks this table against it. 5.1 is
  the line of the owner's test routers. The owner-run `live_*` suites haven't run yet: they
  recorded `live-skip` because no live router was available. What was exercised on real
  hardware is listed under [Confirmed on hardware](#confirmed-on-hardware); everything
  else on 5.1 has the same evidence as the other lines.
- **`documentation-based`** lines are built from the official Keenetic command
  reference manuals and tested only against the router simulator in `kcc-testkit`,
  not on real hardware. The dashboard of such a router says so. Reads and changes stay
  allowed; migration and preset applies onto such a target need an explicit
  acknowledgement.
- **`unsupported`** means firmware older than 4.3, or a version kcc can't read. Reads
  may be incomplete, and there is no command catalog, so validated writes are refused.

## What differs between lines

- **Command catalog.** Each line has its own catalog generated from that line's
  manuals (`catalog/4.3`, `catalog/5.0`, `catalog/5.1`, `catalog/5.2`); a firmware newer
  than 5.2 uses the 5.2 catalog. The 5.2 catalog is built from the 5.2 manuals, plus a few
  commands the 5.2 release notes name and no manual documents yet (`source: release-notes`,
  syntax as the release notes give it, never seen on a router); a command new in 5.2 is
  refused before anything is sent on 5.1 and older. Commands missing from a router's catalog
  are refused before anything is sent, so pages and tools hide them. The 5.1 catalog also
  holds what a KN-1811 on 5.1.10 showed of its own command tree: commands no manual
  documents (`source: router`, known for that model), commands the router answers but
  does not list (`hidden`), and manual commands that model lacks (`absent_on`). The 5.2
  catalog holds the router-only commands a KN-1811 on 5.2.2 lists through `help`
  (`source: router`); it has no `hidden` or `absent_on` fact, because those need a probe
  of each path and none has been made on 5.2, so the hidden reads of the 5.1 catalog
  (`show nvox status`, `show ntce chart`, ...) are unknown on 5.2 until probed. That
  observation is a command tree read on one router, not a hardware test: a 5.2 router's
  tier stays `documentation-based` until hardware evidence is in. See
  [catalog/README.md](../catalog/README.md).
- **Sign-in.** kcc picks the scheme the router advertises: `x-ndw2-interactive` on
  the lines up to 5.1, `x-ndw4-interactive` (Argon2-based) when the router offers it with an
  endpoint (its realm is optional), or HTTP digest. A 5.2.2 router offers both schemes, its ndw4
  offer without a realm: automatic selection prefers ndw4 and runs its exchange. When the router
  refuses the login at the exchange's first step (it holds no ndw4 form of an account whose password
  was set before 5.2), automatic selection signs in with ndw2 on a fresh challenge, as the router's
  own web interface does. `auth = "ndw2"` pins ndw2 while the router still accepts it. ndw4 is tested
  only against the simulator and has not been completed on hardware yet; see
  [Confirmed on hardware](#confirmed-on-hardware). The vendor has
  said ndw2 is to be removed from the firmware (a Keenetic forum Q&A with the NDMS team), so ndw4
  against a real router is on the [backlog](BACKLOG.md).
- **Migration direction.** Configuration moves only onto the same or a newer line.
- **IPv6 access lists.** The 5.1 catalog knows `ipv6 access-list` and
  `interface ipv6 access-group` from a router's own command tree, not from a manual, and the
  5.2 catalog from its manual; the 5.1 catalog does not say whether they have a `no` form, so
  kcc takes it from its own overlay (`[[prefix_no]]`) for the removal of a rule and of a
  binding, which is unchecked on hardware. The 5.2 manual types a rule's protocol and ICMP
  type and code as numbers, which the words kcc sends (`tcp`, `echo-request`) are not, so the
  5.2 catalog keeps them as text, as 5.1 has them.
  The 4.3 and 5.0 catalogs lack them: kcc offers no IPv6 list there and says so. IPv6 pinholes
  (`ipv6 static`) are in every catalog; the UPnP pinhole table (`show upnp pinhole`) is read
  from 5.0 on.

## Confirmed on hardware

One model on one firmware has been exercised: a **KN-1811 on 5.1.10**. Its read pages
were opened read-only on a real router: clients, DHCP leases and device names, Wi-Fi,
mesh members, IPv4 and IPv6 routes, connection policies, active connections, UPnP,
router users, services, components, storage, schedules, KeenDNS, the log, Entware status
and the Diagnostics tools (ping and traceroute). A read-only capture of the same router
(see [CONTRIBUTING.md](../CONTRIBUTING.md#fixtures)) is the source of the committed
real-shape fixtures that the simulator and the decoders are tested against.

One 5.2 fact was read from a real router (a Netcraze Ultra NC-1812 on 5.2.2, unauthenticated
`GET /auth` and the first ndw4 step only; header names, counts and value lengths, never values): sign-in offers both
schemes in two `WWW-Authenticate` headers. `x-ndw2-interactive` carries `realm`, `challenge`,
`session_id` and `session_cookie` and works. `x-ndw4-interactive` carries only `endpoint` and
`data`; it has no `realm`. The answer also has `X-NDM-Realm`, `X-NDM-Challenge`, `X-NDM-Data`,
`X-NDM-Product` and one `Set-Cookie`, the ndw2 session cookie. kcc's first ndw4 code assumed a realm and refused this
shape; it now needs only the endpoint. For the account kcc signs in with, the router answers the
first ndw4 step (`login` and the client nonce, nothing derived from the password) with 401, its
challenge headers and no `X-NDM-Data`: it holds no ndw4 form of that account, whose password was set
before 5.2 (on 5.1.10 the router stored only its md5 and nt hashes). Its own web interface then signs
in with ndw2, and so does automatic selection now; `auth = "ndw4"` refuses such an account
(`Rejected`, and the WARN `ndw4 exchange failed` says `phase=1 status=401 kind=no_data`). Public
reports say an account created on 5.2 has the ndw4 form and no ndw2 one. A complete ndw4 exchange
on hardware is still unverified; the 5.2 tier stays `documentation-based` because nothing else of
5.2 was exercised. A failed ndw4 sign-in logs one WARN `ndw4 exchange failed` naming the request
(`phase` `1`, `2`, `3` or `check`), the answer's status and a failure class, never a value.

This is not a statement about other models or lines: 5.0, 4.3 and 5.2 and every model other
than KN-1811 are still known only from the manuals and the simulator, and the
fixtures' real-shape answers are those of that one router. Behaviour the hardware has not
shown, for example some write read-backs, stays listed in
[BACKLOG.md](BACKLOG.md). On a real KN-1811 on 5.1.10 a DNS-over-HTTPS add was accepted
by the router, and the router keeps encrypted upstreams as rows of its configuration
(`show rc dns-proxy`), not in `show dns-proxy`; kcc now reads those rows. The DNS server
changes, removals included, are tested against the simulator and that one hardware attempt;
the write read-backs not yet seen on hardware stay listed in BACKLOG.md. On 5.1.10 a router reports no online state for mesh members, so
the mesh page has no Status column and `keenetic_mesh_member_up` is not emitted.

## Models

The catalogs cover the Keenetic models with an English manual for each line
([catalog/sources.lock](../catalog/sources.lock)); when a router's model isn't in the
catalog, kcc uses the union of all models of that line. Netcraze models map to their
nearest Keenetic hardware id (`NETCRAZE_ALIASES` in `kcc-rci`); no Netcraze hardware
has been tested. The simulator models KN-1811, KN-1010, KN-3810 and NC-3013.
