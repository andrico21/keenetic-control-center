# Presets, settings copy and migration

kcc moves configuration between routers in two ways:

- **Presets and settings copy** move selected groups of settings (DNS, routes, Wi-Fi,
  ...) onto a router that keeps the rest of its configuration.
- **Migration** replays a whole configuration onto another router, usually a fresh one
  replacing an old one.

Both read the source's **startup** configuration (from a router, a kcc backup or a
saved file), so changes applied on a source router but not saved to its startup
configuration aren't copied. Both apply under the
target's fail-safe timer and verify what they wrote. Neither saves to the startup configuration
until you choose to. The Web UI pages are described in [USER_GUIDE.md](USER_GUIDE.md); this document
explains the rules.

## Presets and settings copy

### Groups

A preset is a set of groups captured from one source. Each group selects whole
configuration lines:

| Group | Lines it takes | Secrets |
|---|---|---|
| `dns-secure` | `dns-proxy` TLS and HTTPS upstreams, filter, intercept, rebind protection, max TTL | kept encrypted |
| `dns-records-routing` | `ip host`, `object-group fqdn`, `dns-proxy route` | none |
| `policies` | `ip policy` | none |
| `static-routes` | `ip route`, `ipv6 route` | none |
| `firewall` | `access-list`, `interface * ip access-group` | none |
| `vpn-clients` | WireGuard, OpenVPN, IPsec, ZeroTier, OpenConnect and proxy interface settings, L2TP/PPTP/SSTP interfaces, IPIP, GRE, EoIP and IPv6-in-IPv4 tunnels, `crypto` | WireGuard keys regenerated |
| `wifi` | Wi-Fi SSID, authentication, encryption, hidden SSID, schedule, up | kept encrypted |
| `system-baseline` | time zone, NTP, remote syslog, SSH/Telnet/UPnP/NTP services, SSH/Telnet/HTTP security levels | kept encrypted |
| `router-users` | `user` | kept encrypted |
| `schedules` | `schedule` | none |

The definitions live in `crates/kcc-migrate/rules/groups.toml`.

### Dependency inclusion

A group can depend on definitions its lines refer to. When a selected line names an
interface, a connection policy, an FQDN object group or a schedule, the definition of
that object is pulled in too. For example a DNS route pulls the policy and object group
it references, and a Wi-Fi schedule pulls the schedule. The review lists every pulled
line with its reason.

### Merge and Mirror

- **Merge** (default) adds or updates the captured lines and keeps everything the
  target has on its own.
- **Mirror** does the same, then removes target lines in the selected groups that the
  preset doesn't have. Only lines inside the selected groups are removed.

### WireGuard keys

By default kcc doesn't copy captured WireGuard private keys. The target generates new
keys, and the results list the new public keys, so you must update the peers. Use
`--keep-wireguard-keys` in the CLI (or the option in the Web UI) to copy the private
keys instead. Two routers then share one WireGuard identity, so kcc adds a warning to
the results.

### Rules for applying

- The target's firmware must be the same as or newer than the source's.
- A documentation-based target firmware needs an explicit acknowledgement
  (`--ack-documentation-tier`).
- The Web wizard maps the source's interfaces, ports and radios onto the target's (step
  3); `kcc migrate` and the MCP plan use the default maps, in which an object keeps its
  name, and a bridge member the target doesn't have is skipped as missing hardware.
- A line bound to router hardware is matched against the target's own interfaces, not
  decided by a router model (see Hardware-bound lines below): a line whose hardware the
  target lacks is left out until you include it.
- Router-user password hashes are realm-bound (see below): a hash is copied only when the
  target's realm is the source's realm, spelled exactly; otherwise you type the password.
- Lines kcc can't send through a validated request are marked `unsupported` and left
  out. The CLI plan, the MCP plan and the Web wizard's review and preview show the same
  classification, so the counts there are the ones the apply uses.

### Finishing

After apply and verification you choose:

- **Keep on the router, not saved** (`keep-unsaved` on the command line): stop the
  fail-safe timer and keep the changes applied on the router only; they are not saved to
  the startup configuration, so a reboot undoes them.
- **Save to startup** (`save`): write them to the startup configuration; they survive a
  reboot.
- **Roll back** (`rollback`): restore the configuration from before the run.

The CLI requires `--finish keep-unsaved|save|rollback` when it has no terminal.

### Scheduled presets

A weekly scheduled action can apply a stored preset (see `kcc serve`'s scheduled
actions). Nobody is there to answer questions, so a scheduled apply is narrower than an
interactive one:

- **Merge only.** Mirror mode is never offered.
- **Planned again at every run** against a fresh inventory of the router, with the
  owner's role at run time narrowed to the router and the preset's source router. The
  owner needs `Read`, `Migrate`, `Write` and `Save` on the router and `Read` and
  `Migrate` on the source router; a role that lost them pauses the schedule `forbidden`.
- **Refused** when creating the schedule, and **skipped** with a reason at a run:
  a plan that still needs input or conflicts with the router (`not_ready`), a line of the
  management phase (`management_lines`: it can cut kcc's connection or change its
  sign-in password), a WireGuard private key, copied or generated (`wireguard_key`),
  a router on a documentation-based firmware line when the schedule carries no
  acknowledgement (`documentation_tier`), firmware older than the preset's (`firmware`),
  or a preset that is gone (`preset_unavailable`). Component installation is never part
  of a preset apply.
- **Never saved.** A verified apply ends with "keep on the router, not saved": the
  fail-safe timer is stopped and the changes stay applied on the router only, so a
  reboot undoes them. Every message about the run says so, and the run records the router's
  `show last-change` checksum.
- **Rolled back** when a line fails or verification fails: the router returns to its
  saved configuration (`preset_rolled_back`).
- **When the rollback or the keep-on-the-router step itself fails**, the run keeps the
  router's lease until the fail-safe timer has run out, then reads `show last-change`: it
  reports that the router restored its saved configuration (`preset_restored`), or, when
  changes are still applied but not saved or the router does not answer, that the state is unknown
  (`preset_state_unknown`); check the router then.
- An apply that fails before any line is sent is not rolled back; when the fail-safe
  timer's arming could not be confirmed, the message says the timer may still be armed
  (`preset_failed_armed`), and the run keeps the router's lease until the timer's
  interval plus one second has passed, then ends. Interactive applies free the lease at
  once.
- A busy router (lease or job) is tried again like any scheduled action, with a new
  plan each time. The run is the migration job of the applier.

### Storage

Stored presets are encrypted in `<state>/presets/`. Capturing under the id of a stored
preset replaces it only when you hold `Migrate` on its source router; otherwise the
capture is refused. A preset of a router outside your scope is not listed, and showing,
deleting or applying it answers like a missing preset. Transient copies (`kcc copy`, Copy
settings in the Web UI) are never stored as presets. MCP transient presets and Web UI
drafts of a new preset live in memory and are lost on restart.

### Example

The examples use the same router as source and target so they run anywhere; in practice
`--router` (or `--to`) names another router.

```bash kcc-doc-test
kcc router add home --url "$ROUTER_URL" --login admin --password-file router.pw
kcc preset capture --from home --groups dns-secure,static-routes --name lan
kcc preset list
kcc preset show lan
kcc preset plan lan --router home --mode mirror
```

Copying straight from one router to another, then rolling back:

```text
kcc copy --from home --to lab --groups dns-secure --finish rollback --confirm-destructive lab
```

## Migration

### How it works

1. **Source**: the startup configuration of a router, a kcc backup
   (`backup:<router>/<name>`) or a saved file (`file:<path>`).
2. **Target inventory**: kcc reads the target's model, firmware, ports, radios,
   interfaces and current configuration without changing anything.
3. **Mapping**: source ports, radios and interfaces are mapped onto the target's. A
   mapping applies to every line that names the object, including lines with encrypted
   secrets or WireGuard keys. A radio mapping (`WifiMaster0` -> `WifiMaster1`) also
   moves the radio's access points (`WifiMaster0/AccessPoint1` ->
   `WifiMaster1/AccessPoint1`) unless an access point has its own mapping. Presets use
   the same mapping rule.
4. **Classification**: every source line gets a disposition (below).
5. **Plan**: lines in replay order, with redacted reports in JSON, Markdown and HTML.
   Each report item shows the source line and the line sent, with every secret replaced
   by `<redacted>`; the Markdown and HTML headings are in your language.
6. **Apply** under the fail-safe timer, line by line, then verification.
7. **Finish**: commit (fail-safe commit and save) or roll back.

### Firmware rule

The target firmware must be the same as or newer than the source's, and at least 4.3.
The source version comes from the configuration header or the live router; when
neither has it, planning stops. A documentation-based target needs an acknowledgement.

### Clean target

Migration expects a target in factory or near-factory state. Lines the target has and
the source doesn't are reported as residual and flagged `target_not_clean`; the plan
still proceeds and leaves them in place unless you choose to remove them in the review.
Factory-reset the target first for a predictable result.

### Verification

After the last line, kcc reads the target's running configuration back: every planned
line must be there, every planned removal gone, and nothing else changed. It then checks
the link of the management interface, the interface whose address kcc connects to (as
reported by `show interface`); a down link fails verification. When no interface holds
that address (NAT, a port forward), no link is checked and the apply report says so with
an empty `management_interface`. Internet reachability is only recorded (`internet` in the
apply report): a target on the bench without an uplink still verifies.

The same management interface decides which lines are management changes, replayed last
and followed by a reconnect. When it is unknown, an address or security-level change of
any bridge counts as one.

### Dispositions

| Disposition | Meaning |
|---|---|
| `copy` | replayed unchanged |
| `remap` | replayed after a mapping or your replacement value |
| `skip-hardware` | left out: describes hardware the target lacks or was not asked about (see Hardware-bound lines) |
| `skip-identity` | left out: carries the source's identity |
| `needs-input` | blocks until you supply a value or decision |
| `unsupported` | left out: the target catalog can't validate it |
| `conflict` | blocks: the target has a different value, an encrypted secret included; choose which wins |

Bridge membership is retained when the target already reports the member or when the
same plan has an executable setting that creates the mapped logical interface. To keep
missing source hardware fail-closed, kcc treats `GigabitEthernet<n>/<n>`, `WifiMaster<n>`,
`WifiMaster<n>/AccessPoint<n>`, `FastEthernet*`, `Usb*`, `Ethernet*`, and the `ISP` port
alias as physical, except a `/Vlan<n>` suffix on a switch name (the configuration creates
the VLAN); every other interface name is treated as logical. This split is a name
heuristic derived from the catalog and known router inventories, not a hardware-verified
fact.

### Hardware-bound lines

kcc decides a hardware-bound line from what the target reports, never from a router model
or firmware name. It looks the hardware up in the target's own `show interface` list, keeps
the answer as the line's evidence, and the evidence picks the disposition. The plan, the
report (an `evidence` key on each item and a `hardware_bound` count) and the review show it.

An entry counts as hardware only when its own kind and its `id` both say so: a switch port
(`Port`, `id` `GigabitEthernet<n>/<n>`; a router keys it by the number on its case, never by
its name), a base port (`GigabitEthernet<n>`), a switch VLAN (`Vlan`) or a radio
(`WifiMaster`), each with an `id` of that kind's shape. An alias is a name the router's
operator chose (`interface-name`), so it never says the target has hardware: a bridge
renamed `GigabitEthernet0/4` does not give the target that port. An alias answers one
lookup only, the member of a bridge (`interface <bridge> include <member>`), which a router
lists by the name the member has.

The segment an IPv6 subnet is bound to (`ipv6 subnet <name> bind <interface>`) and the two
interfaces of a PPPoE pass-through (`pppoe pass through <wan> <lan>`) follow the same rule: the
line is copied when the target reports each interface, the same plan creates it or the
interface map sends it to one that does, and otherwise it is left out with the target-lacks
reason and can be included by its number.

| Evidence | The target | Default |
|---|---|---|
| `migration-evidence-matches` | has the hardware the line names, under the name your maps give it (for a VLAN: the switch it hangs on, or the VLAN itself) | copied (`remap` when a map renamed it); a radio whose bands were not compared is copied "by name" |
| `migration-evidence-differs` | has a radio that shares no frequency band with the source's | left out |
| `migration-evidence-target-lacks` | has no such interface (for a VLAN: no such switch and no such VLAN) | left out |
| `migration-evidence-not-asked` | was not asked: no read answers for this kind of line, or its interface list could not be read | left out |

The lines asked of the target are those whose interface is a switch port, a switch VLAN,
a base port or a radio (`GigabitEthernet<n>`, `GigabitEthernet<n>/<n>`,
`GigabitEthernet<n>/Vlan<n>`, `FastEthernet*`, `Ethernet*`, `WifiMaster<n>`). A port, a base
port or a radio is matched against the target's interface list by its own name: it exists
on the target or it does not. A VLAN (`<switch>/Vlan<n>`, on a `GigabitEthernet`,
`FastEthernet` or `Ethernet` switch) is different: the configuration creates it, and a
target of the same model lists only the VLANs its own configuration already has, so
matching it by name would leave out exactly the VLANs a migration exists to create. A VLAN
line is matched against the switch it hangs on instead: it is `matches` when the target
lists that switch's base port (`<switch>`, under the name your maps give it) or lists the
VLAN itself, and `target-lacks` when it lists neither. The bridge memberships that name a
VLAN follow the VLAN's lines: kept when they are copied, left out with them. A Wi-Fi
network on a radio (`WifiMaster<n>/AccessPoint<m>`) follows its radio's map and is not
asked. A radio differs only when both routers' bands are known, which needs a source
router that kcc read: the Web wizard reads a source router's bands, a file or a backup has
none. A radio whose bands, or whose target's, are not known is still copied when the target
has a radio of that name, and its reason says it was found by name only
(`migration-reason-hardware-on-target-by-name`: its bands were not compared); only a radio
whose bands were compared reads as the same hardware. LEDs, buttons, USB power, Entware, printers, a radio's calibration,
the DECT base and the phone ports (`nvox dect`, `nvox fxs`) have no read that answers for
them: they carry `not-asked` and are left out. The source's diagnostic capture
(`monitor`) is not hardware: it has no evidence and cannot be included.

A left-out line that has evidence can be included, and the plan then sends it (reason
`migration-reason-operator-included`). A line is included by its number in the source, so
including one line never includes another, even when they differ only in their last word
(two phone ports, the flag lines of a radio, a port's two `switchport mode` lines): the
number names the line whatever else is left out, and holds no value, a PIN included
least of all. An included line must still be one the target's catalog can build;
otherwise it stays `unsupported`. A secret is masked in the plan, the report and the logs
whether the line is left out or included.

Include a left-out line, or leave any line out, by its item number: the `source_index` of
each item of `kcc migrate report --format json`, which the Markdown and HTML reports
print too, as `#N` at the end of the item's parenthesis (Markdown) and as the item's last
paragraph (HTML). On the command line:

```bash
kcc migrate report --from router:home --router home --format markdown --out report.md
kcc migrate plan --from router:home --router home --include 17 --exclude 4,9 --out plan.json
```

`--include N,..` and `--exclude N,..` belong to `kcc migrate plan`, `report` and `apply`.
`apply` takes the lists of the plan it applies: a plan made with other lists is refused
(exit 5, "The plan no longer matches the routers"), as it is for any other choice. An item
the source does not have, an item in both lists, and an `--include` of a line that is not
a left-out hardware-bound line (a copied line, or the diagnostic capture) are exit 4; the
message names the number, never the line, and nothing is sent. Items keep the numbers of
the source whatever is left out, and so does every other number a plan carries: the lines
of its phases (the plan file's `phases`) and the `applied` and `failed` lists of the apply
report are the same numbers, so a failure names the line you can find in the report. The
JSON report gives each item's evidence key.

`kcc_migration_plan` takes the same lists as `include` and `exclude`:

```json
{"host": "home", "source": "office", "include": [17], "exclude": [4, 9]}
```

Each item and each blocked entry of its answer has an `evidence` member (the key above,
`null` for a line that is not bound to hardware). An `include` that names no item or a
line that cannot be included is `validation_failed`; a number in both lists, or a list of
more than 4096 numbers, is `invalid_arguments`. Nothing is written either way, and
`kcc_migration_apply` applies the plan the tool recorded under its plan id, so it applies
exactly the lists that plan was made with.

The Web wizard's review shows each hardware-bound line's evidence under its reason and
each row's item number (`#N`, the number the command line and the reports use; the
column next to it is the line in the source text). One sentence above the table counts
the hardware-bound lines, those the plan leaves out, and why: the target lacks the
hardware, it was not checked, or a radio is on other bands. A left-out line that has
evidence has an unchecked Migrate anyway box: check it to include the line, uncheck it to
leave the line out again. Every Migrate box is named by its item number and the setting
(without its last word). The choice is kept by the line's number in the source, so it
holds when you leave other lines out, and choosing another target starts it over.

Capture requirement: whether a router has a DECT base or phone ports can only be
answered by `show nvox fxs-ports` and `show nvox handsets`. The catalog lists them but no
capture shows their answers, so kcc does not send them and does not guess their shape.
They need a read-only capture (shapes only) on a router that has the `nvox` component,
and a second one on a router without the hardware to see whether the answer is empty.
Until then the DECT and phone lines stay `not-asked` and are included by hand.

### Never migrated, and why

- **Identity**: KeenDNS registration and booking, cloud registration, ACME and other
  certificates and PKI material, mesh pairing, interface MAC addresses, kernel
  tunables set with `system set`. Copying them would clone the source's identity.
- **Agreements**: `dpn accept` and `eula accept` aren't replayed; the target's own
  agreement texts are shown for you to accept.
- **Hardware**: LEDs, buttons, USB power, radio calibration, USB and printer settings
  tied to the source device, and a mesh member's update channel (it names that member's
  node). They are left out by default and can be included (see
  Hardware-bound lines).
- **Entware**: the router's `opkg disk`, `opkg chroot`, `opkg dns-override`, `opkg initrc`,
  `opkg timezone` and `opkg object-group` lines describe the source's own Entware
  installation, so a migration reports them as skipped hardware settings and presets
  don't capture them. To run Entware on the target, set it up there (`kcc entware setup`,
  [USER_GUIDE.md](USER_GUIDE.md) System > Entware).
- **Telephony hardware**: `nvox dect` (the DECT base, its PIN and serial) and `nvox fxs`
  (the phone ports) are left out by default, because the target is not asked whether it
  has them (see Hardware-bound lines). Include them to copy them; the PIN stays masked.
- **Diagnostic capture**: every `monitor` line is skipped by rule. It is the source's
  packet capture: its output directory is bound to a volume, its filter holds the source
  site's host addresses, and its enable would start a capture on the target.
- **Actions**: `system update acknowledge`, `easyconfig components` and `easyconfig pppoe`
  lines do something on the source rather than set something the target keeps; they are
  skipped.
- **Wi-Fi networks**: the lines of an `mws wlan` group need the Wi-Fi system component. A
  target without it holds every line of the group as `needs-input` (install the component);
  with it the group is copied, its password line as a router prints it (`wpa psk ns3 ...`)
  as a secret, and its `enable` line is held when the password line is not sent, so a network
  is never applied enabled without its password.
- **IntelliQoS and the application filter**: `ntce` lines are copied. A client's assignment
  (`ntce filter assign host <mac> <profile>`) whose client neither the target nor the source
  registers is `needs-input`; an assignment to a segment, and an upstream rate limit, that name
  an interface the target lacks are held like any line that names a missing interface. A profile
  is sent whole or not at all: when a line of a profile is not sent (a firmware that has no
  line to switch it on, an operator decision still open), every other line of that profile and
  every assignment of it is held with its reason, and can be included by its number. `ntce stats`
  is the analyser's own state and is skipped.
- **Keyword filter** (`ip hotspot filter`, 5.2): a target without the Domain keyword filtering
  component (`keyword-filter`) holds every line of the group as `needs-input` (install the component);
  with it the lines are copied. A client's assignment (`ip hotspot filter assign host <mac> <profile>`)
  whose client neither the target nor the source registers is `needs-input`; an assignment to a segment
  the target lacks is held like any line that names a missing interface. A profile is sent whole or not
  at all, as the application filter's is: when a line of it is not sent, every other line of the profile
  and every assignment of it is held, and can be included by its number. The keyword groups a profile
  names (`object-group fqdn-keyword`) are ordinary lines copied by the default rule; that a profile's
  group exists on the target is not checked.
- **File sharing and media**: the options of the SMB server (`cifs automount|permissive|map-hidden`),
  WebDAV, the services (`service cifs|dlna|torrent|udpxy`) and the ports, names and disk priority of
  the media server, the torrent client and udpxy are copied. A share (`cifs share`), a DLNA
  directory and the torrent client's downloads folder name a place on a volume of the source, which
  the target may not have: each is held (`needs-input`) until you include it by its number once
  the place exists on the target. WebDAV's `security-level public` and the torrent remote control
  `rpc-port <port> public` publish an application to the Internet: each is held for review
  (`needs-input`) like a published proxy entry, and the same lines kept private copy. The
  interface the DLNA server or udpxy listens on is held like
  any line that names a missing interface. Printers are bound to hardware and are left out, and
  can be included by number.
- **Telephony**: SIP lines (`nvox sip <id> ...`) and the settings lines share (`nvox sip-common`,
  call history, phone book, parallel calls, phone timers, dialling) are copied, a SIP password
  as a secret. A `blacklist` or `whitelist` of one number is copied (the numbers are private, and the
  review says so beside the line), and so are the `enable-blacklist`, `enable-whitelist` and
  `enable-whitelist-phonebook` switches of its list. A list of several numbers holds a `|`, which the
  catalog's line check refuses (as in a `digit-map`): it is left out as unsupported and set by hand.
  The switches of a list that is not sent, because it is unsupported or because you left its line out
  of the plan (CLI `--exclude`, MCP `exclude`, the Web wizard), are held with it and cannot be included
  by number, so the migration never enables a source's whitelist without sending its numbers.
  The DECT base, its handsets and the phone ports (`nvox dect ...`, `nvox fxs ...`)
  are hardware of the source: they are held with their reason and can be included by number. So
  are the handsets a line names (`incoming-mask`, `outgoing-mask`), but the command catalog types
  such a handset as `1`, `2` or text it cannot check, so an included mask line is still left out
  as unsupported and is set by hand. A SIP line is
  sent whole or not at all: when its password line is not sent (the target holds another password
   for the line and you have not chosen), every other line of that SIP line is held too, so a line
   never arrives without its password. A SIP line's incoming call filter (the blacklist and whitelist
   options and their enable switches) is treated the same way: a list of several numbers holds a `|`,
   which the catalog refuses as unsupported, so the list line is left out as unsupported and set by hand,
   and its switches (`enable-blacklist`, `enable-whitelist`, `enable-whitelist-phonebook`) are held with
   it. When you exclude a filter list from the plan (via `--exclude` on the CLI, `exclude` on MCP, or by
   deselecting on the Web wizard), the switches are held whether or not the excluded list appears in the
   migrated lines, so a list never arrives enabled without its numbers. The switches are held only: they
   cannot be included by number, as hardware lines can be.
- **Embedded save commands**: the plan never contains a save; finishing is your choice.

### Lines that wait for you

Some commands exist only in the router's own command tree, so no manual and no rule has
judged them. A line of such a command that is classed above an ordinary write (it can cut
access, start a scan or change a management setting) is never copied unseen: it is
`needs-input`, and the plan stays blocked until you leave the line out. The same holds by
rule for `authentication` (login methods), `ip dhcp relay`, `ip nat to-source` and
`ip http proxy <name> security-level public` (a copied entry would be published to the
Internet) and `ip http proxy <name> upstream ...` (the device it forwards to belongs to the
source network); the other lines of an entry are copied, so the target gets it private and
without a destination until you include them; the
source's packet capture (`monitor`) is not among them, it is skipped (see above).

A password or a component can be supplied, but a held line has nothing to type: it
either goes or stays out. The Web review lets you leave a setting out,
`kcc_migration_plan` takes the source setting indices to leave out (`exclude`), and
`kcc migrate plan|report|apply` take `--exclude N,..` (see Hardware-bound lines for the
numbers). Until you leave a held line out, `plan`, `report` and `apply` stop with exit 4
("The plan needs more input"). The message names each held line by its line number in the
source text, its item number (the number `--exclude` takes) and the rule that holds it,
never by the line's text, which may hold a secret.

### Realm-bound passwords

Router-user passwords are stored as hashes bound to the device's authentication realm
(`md5(login:realm:password)`, over the realm's exact bytes). kcc compares the realm the
source's hash was made for with the realm the target reports, character by character:
a saved configuration's `Model` header line stands for the source's realm, and a
preset keeps the `Model` of the configuration it was captured from.

- When the two are the same, kcc copies the hash as it is.
- When they differ, even only in letter case, when the source names no model, or when
  the target reports no realm, the hash would not work there, so the line is
  `needs-input`: you type each password (CLI: `--user-password <user>=<file>`) and kcc
  sends it as `user <name> password plain`, encrypted in kcc until the migration ends.

A password you type for a user always wins: kcc sends it even when the source's hash was
made for the target's realm and would otherwise be copied.

### Management phase and reconnect

Lines that change how kcc reaches the target (management interface address or security
level, HTTP port or SSL) move to a final phase and need the address kcc should use
afterwards (`--reconnect-url`). kcc switches to it after those lines and allows two
minutes per transition to reach the router again. A target defined in `kcc.toml` cannot
move: kcc refuses the new address (the log names the `url` to set in `kcc.toml`), stores
nothing, and the run ends like a failed reconnect.

A line that sets the password of the router account kcc signs in with
(`user <login> password plain|md5|nt ...`) is a management line too, in migrations and
in presets (Merge and Mirror). kcc must know that new password: a password you typed for
that account (CLI: `--user-password <login>=<file>`) is used; a hash copied from a router
with the same realm carries no password kcc can use, so the run is refused with "router
password required" before anything is sent. kcc reconnects with the account's current
password until that line has run, and with the new one after it. A line that would
remove that password is refused.

### Fail-safe behaviour

- kcc arms the target's fail-safe timer (900 s by default, 300 to 3600) before the
  first migrated line and renews it while it works. A factory-fresh target gets its
  admin password first.
- If a step before the first migrated line fails (accepting an agreement, installing a
  component), kcc disarms the timer again; when it can't confirm the disarm, it reports
  that the timer may still be armed (MCP `management_not_sent_fail_safe_armed`). Installing components reboots the target onto its
  saved configuration, which clears the timer, and the run ends asking for a fresh plan.
- Lines are sent one at a time, so a rejected line stops the run before later lines
  execute.
- On failure, or Stop, kcc rolls back. If kcc stops or loses the router, the timer
  restores the saved configuration by itself.
- Encrypted (`ns3`) secrets are sent as they are; only an explicit rejection makes kcc
  retry with the decoded value.
- After a kcc restart the wizard can't resume an apply: it ends as interrupted and the
  router's timer restores the saved configuration.
- An applied run nobody finishes holds the target only while the router's timer runs.
  When the timer's interval has passed since its last renewal, the router has restored
  its saved configuration, so kcc lets the target go: the Web run ends as rolled back by
  the router, and an MCP migration or preset apply is closed (its report stays readable
  for an hour). Other writes to the target are refused until then.

### Raw restore caveats

Configuration and backups offers a raw restore of a backup onto the same router model:
kcc uploads the file as the startup configuration, reboots, reconnects at the current
address and compares the router's checksum with the uploaded text. A router's checksum
covers the exact bytes of its file (CRLF line endings included, the header lines left out),
so a backup is kept and uploaded byte for byte.

- The backup must name the same hardware and a firmware version; otherwise use the
  wizard. Its `Model` header must be, letter for letter, the `Model` header of the router's
  own configuration (a saved configuration spells the model `<brand> <name>`, which is not
  what `show version` prints, so that is never compared); no list of known models is
  involved. A router whose configuration names no model cannot be confirmed and is refused.
- Firmware that rewrites the configuration text fails the checksum check.
- There's no live progress, and a backup that changes the management address ends
  with "the router did not answer".

### Rehearsal advice

- Rehearse on a spare router marked `test_device = true`, with the same firmware line
  as the real target.
- Read the plan and report first (`kcc migrate plan`, `kcc migrate report`), then apply
  with `--finish rollback`, check the result, and run again with `commit`.
- Keep a backup of the target and of the source.

### CLI

```bash kcc-doc-test
kcc migrate plan --from router:home --router home --out plan.json
kcc migrate report --from router:home --router home --format markdown --out report.md
```

`--from` (here and in `kcc preset capture` and `kcc copy`) is `<router-id>` or `router:<id>`,
`backup:<router>/<name>` or `file:<path>`.

`kcc migrate apply --from <source> --plan plan.json --finish commit|rollback|keep`
re-plans from the same inputs and refuses if the plan changed. Apply asks for confirmation
on the terminal (or accepts `--yes` for automation); refusal exits 10. `kcc migrate finish
commit|rollback` finishes a kept migration through the router's fail-safe timer.
Applying, keeping and saving need `Read`, `Migrate`, `Write` and `Save`, which the built-in
`operator` role holds: the recovery timer around the run is armed, kept alive and disarmed
under the run's `Migrate`. A rollback finish (chosen with `--finish rollback`, `finish
rollback` or a rollback button) and a plan that installs components also need
`Destructive`, checked before any router request. `--finish rollback` of `migrate apply`,
`preset apply` and `copy` also needs `--confirm-destructive <router>` (a `--yes` alone does
not confirm it), as `finish rollback` does.
When a verification failure causes the router to roll back, apply prints
"Migration verification failed. kcc rolled back automatically and restored the startup configuration." and exits 6.
Any other failure after the first migrated line is rolled back too (by kcc, or by the
router's timer when kcc lost it); apply then says how many lines were applied before the
run stopped and exits with the failure's code (6 for a router failure). Rolling back a run
that is already back on its saved configuration sends nothing and succeeds.
In router mode, migration commit, preset save and `kcc config failsafe commit` use the
native commit, which saves the startup configuration; in other modes they save and cancel
the scheduled reboot.
`kcc config failsafe commit` controls a standalone timer, so in those modes it requires
`Destructive` before saving. An explicit rollback uses the native fail-safe rollback
in router mode and reboots the router at once in other modes, so it restarts with its
saved configuration.
If disarming fails, the command reports that recovery remains armed; a completed save
is reported separately.

A refused commit, save or explicit rollback, or a lost reply before confirmed disarm,
also leaves the finish incomplete. So does a commit or keep that finds the target changed
since verification, or cannot detect the target: it sends nothing, and the timer stays
armed until you roll back or it runs out. CLI finishes exit 6 and all front ends audit
outcome `failed` with `fail_safe_armed: true`.
If the router accepts an explicit rollback and then stays unreachable during the bounded
restore check, scheduled-reboot mode reports that the router is restarting with its saved
configuration; router mode conservatively reports the recovery outcome as unknown and armed.
MCP `kcc_migration_finish` returns `management_outcome_unknown_fail_safe_armed` for
these closing failures, `management_applied_fail_safe_armed` when only the disarm failed,
and `management_saved_fail_safe_armed` when the configuration was saved but the disarm
failed. Treat recovery as armed even when a lost native commit reply means the router
may already have saved and disarmed. A scheduled-reboot rollback the router accepted
before it went silent returns `migration_rollback_restarting` and closes the migration:
every surface reports that the router is restarting with its saved configuration, and
none offers to finish it again.
If the role loses `Save` after apply, finish returns
`management_not_committed_fail_safe_armed`: commit was not sent, recovery remains
armed, and the migration stays available for retry after the role is fixed.
When a scheduled-mode save succeeds but disarm fails, the saved configuration already
contains the changes. A subsequent reboot or scheduled rollback loads that saved
configuration; it does not necessarily undo the migration. Keep the pre-run backup
if you need to restore the earlier configuration.

### Wi-Fi uplink stations

The settings of a station (`interface <radio>/WifiStation<n>`: network name, security, description,
`up`) are copied to a target that lists a station of the same name in its own `show interface`; a
target without it holds the lines with the hardware reason, and you can include them by number. A
station is sent whole or not at all: its password line is copied as the router stores it, and when
that line is not sent (the target holds another password the operator has not decided about, or
its catalog cannot build the line) every other line of the station is held with its reason, so a
station never arrives up without its password.

### Tunnel connections

A tunnel connection (`interface PPTP<n>`, `L2TP<n>`, `SSTP<n>`, `OpenVPN<n>`, `IPIP<n>`, `Gre<n>`,
`EoIP<n>`, `IPv6in4<n>`) is sent whole or not at all. Its lines are copied, the server and the far
end through the secret handling (they are never in a plan text) and a PPP connection's password as the
router stores it, and when one of those lines is not sent (the target holds another password the
operator has not decided about, or its catalog cannot build the line) every other line of the
connection is held with its reason, so a connection never arrives without its server or password
and is never brought up to nowhere. The target needs the matching component (PPTP, L2TP, SSTP,
OpenVPN, IPIP, GRE or EoIP); the component identifiers have not been verified on a router, so a
target that lacks one refuses the lines itself instead of the plan waiting for an installation.

A profile import (`interface <name> openvpn|wireguard import <url>`, KeeneticOS 5.2) is an action
the router runs once, so it is left out of a migration with the reason "an action of the source"; the
interface it made is an ordinary interface of the source's configuration and migrates as one, its
WireGuard keys through the secret handling. The `pppoe host-uniq` line of a PPPoE connection is an
ordinary line of its interface and is copied with it. The `standby enable` and `standby timeout`
lines (the on-demand connection type) are ordinary lines of their interface too.
