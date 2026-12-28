# User guide

This guide covers the kcc Web UI page by page. The UI lives under `/ui/` on the
address `kcc serve` listens on (default `http://127.0.0.1:8443/ui/`). Every page checks
your role: pages and buttons you have no permission for are hidden or answer
"Forbidden", and every change is written to the audit log.

## Common patterns

- **Router switcher.** The masthead's Router menu opens the dashboard of another router.
  Router pages live under `/ui/r/<router>/...`.
- **Side navigation.** On a router's page, Clients, Network, Wi-Fi, Routing, Firewall,
  DNS, VPN and System open that router's page of the section. On other pages they open
  the only router you may read, or a list of the routers you may read to pick from.
- **Changes.** A change dialog sends one validated request through the change workflow:
  kcc backs up the startup configuration, checks nobody else changed the router in the
  meantime, applies the change, reads it back and audits it. The result appears as a
  toast: a change is applied on the router now (its running configuration); see
  [When are changes saved](#when-are-changes-saved). A change the router saves at once
  says "Applied and saved to the startup configuration at once".
- **Risky changes.** Changes that can cut kcc off from the router (disabling or
  re-zoning the interface or access point kcc reaches the router through, its Wi-Fi
  schedule, firewall rules on it, the MTU, identity, password, "connect via" or default
  route of the internet connection kcc reaches the router through, creating a segment on
  the interface or access point kcc uses, releasing the KeenDNS name kcc uses) ask first on every
  page. kcc arms no reboot timer unless you ask for it: the confirmation has an unchecked box
  "Use the router's fail-safe timer" (CLI `--fail-safe`; MCP arms no timer, and its confirmation says so). With it, the
  router reboots and drops every unsaved change if the timer runs out; without it, a change
  that cuts access stays until the router is power-cycled. A migration or preset run that
  asked for the timer is kept alive every minute while its results page (or the CLI's finish
  prompt) is open and you have not kept or rolled back; once you leave, it runs out. The
  open page's renewals do not keep you signed in: when your session idles out they stop,
  and the router's timer then runs out. If the run's window passes and kcc cannot verify
  that the router rolled back and turned fail-safe mode off, the run page says so and names
  the command: `no system configuration fail-safe timer`. When
  kcc cannot tell which interface carries its connection (for example when it reaches the
  router through a relay or address translation), it treats every interface as the one it
  reaches the router through, so these changes ask first on any interface; the one exception
  is a bridge whose neighbours in the router's ARP or hotspot records are all on other
  interfaces. Rolling the timer back yourself needs the Destructive permission. If you ask
  for the timer while one is already on or running on the router, the change is refused
  with nothing sent: kcc leaves that timer to you. Deletions ask for confirmation; the most dangerous ones
  need the router's ID (or the object's name) typed, and a destructive change from any page
  asks for the router ID unless the page already asked for a name.
- **Tables** sort by a column header, filter with the search field and page at the
  bottom. On phones they scroll sideways without a visual cue.
- **When a page cannot read the router.** The page or dialog says what happened instead
  of one generic "did not answer". The message is one of:
  - *The router did not answer*: the connection failed or was refused or reset. A line
    under **Details** names the cause (connection refused, connection timed out, a TLS
    certificate problem, the router closed the connection).
  - *The operation timed out*: the router accepted the connection but didn't answer in time.
  - *The router rejected the credentials*: sign-in failed; check the login and password
    (Edit router).
  - *kcc's outbound policy refuses this router's address*: add its network to
    `[outbound] allowed_networks` in `kcc.toml`.
  - *The router answered with an error (HTTP N)*: the status is in the message.
  - *The router reported an error for this request*: the router's own error identity and
    code are under Details.
  - *The router does not have this setting*: the firmware doesn't offer the resource.
  - *The router's answer is too large to show*.
  - *The router answered, but kcc could not read the answer*: the firmware answers in a
    way kcc doesn't know yet. Details name the command and the field that did not fit
    (an array position, never a name or a value) and what was found; the server log has
    the same line. Report it with that line, or with a capture (see
    [CONTRIBUTING.md](../CONTRIBUTING.md#fixtures)).

  Details never contain the router's data. A change that fails after it was sent shows
  "Router said" with the router's own message, as before. Server-side lines are
  described in the Podman README's
  [Troubleshooting](../deploy/podman/README.md#troubleshooting).
- **Secrets** (Wi-Fi keys, VPN keys, passwords) show only as Set or Not set, and the
  fields that change them are write-only: a dialog asks for the new value twice and
  never shows the stored one. Leaving both fields empty keeps the stored value and sends
  nothing. The new value goes only to the router, never into a page, a toast, the audit
  log (it records field names only) or the server log, and kcc verifies it by reading
  back that the router stores a value, never the value itself (for router account, PPP
  and Wi-Fi passwords it also requires the stored value to have changed, see Network; a
router that reports no account password at all, as KeeneticOS 5.2.2, cannot be read back,
so kcc says the router accepted the password and it was not read back). Reading a stored secret is a separate Reveal action where a page offers one:
  it needs the RevealSecrets permission, is audited whether allowed or not, and shows
  the value only in its own dialog.

## When are changes saved

- **A change applies on the router now, and is lost on reboot until you save it.** This is
  unlike the router's own web interface, where each Save button saves at once. kcc never
  saves by itself.
- **Saving writes the whole running configuration** to the startup configuration,
  including changes made by others (the router's own interface, its app, another tool).
- **Where to save.** Save to startup on `/ui/r/<router>/config` (offered to roles with the
  Save permission whenever no fail-safe timer is armed), the Save to startup button of the
  dashboard banner, `kcc config save`, or the MCP tool `kcc_config_save`.
- **How kcc knows.** The header of every page about a router says "All saved", "Applied,
  not saved to startup" or "Saved state unknown", and links to where Save is.
  Real routers do not report this, so kcc downloads the running and startup configurations
  and compares their commands (header and `!` lines are ignored; the files are never
  logged or kept). "All saved" is shown only when that comparison proved it. "Unknown"
  means a file could not be read, for example because the login may not download it.
- A comparison is reused while the router's last-change checksum and date stay the same,
  for at most five minutes, and is redone after any change or save made through the same
  kcc process and whenever you open the Configuration page. So a save made elsewhere can
  take up to five minutes to show in the header and on the dashboard.
- `kcc config state` and `kcc_config_state` compare anew: `saved_state` is `saved`,
  `unsaved` or `unknown`, and `unsaved` is `true`, `false` or `null`. The
  `keenetic_config_unsaved` metric is absent while the state is unknown.

## Dashboard and fleet

![Fleet dashboard](images/dashboard.png)

`/ui/` shows one card per router with its status, model, firmware, support tier and
whether changes are applied but not saved to startup, refreshed live. Admins with ManageRouters add, edit, test and remove
routers here (Add router). The router form takes the name, the ID, address, login, sign-in
mode, password or API token, certificate check (verify, or pin one certificate), an
optional read-only polling account, tags and the `test_device` flag. The **Name** is
what people read: it is shown on the Web pages, in Telegram messages, in MCP router lists
and in `kcc router list`, may contain spaces and any script (up to 64 characters), and
may stay empty, in which case the ID is shown. The **ID** is the stable key of the
router: it appears in addresses, logs, metrics, the audit log and `--router`, and holds 1
to 32 lowercase letters, digits or hyphens. Left empty, it is derived from the name (ASCII
letters and digits, the rest becoming hyphens; `router-<n>` when no ASCII is left; `-2`,
`-3` when the ID is taken) and can be edited before saving. Typed confirmations ask for
the ID, not the name. `kcc router add --label <text>` and `kcc router edit --label <text>`
(or `--clear-label`) set the name from the command line. A profile with a name can't be
read by kcc 1.0.0 (see [CONFIG.md](CONFIG.md#routers)). The sign-in mode is
Automatic (the scheme the router offers), ndw2, ndw4, HTTP digest or API token; the
token field appears only for API token and replaces the password. The read-only login
and password are entered together; the poller then signs in with them instead of the
management login, and "Remove read-only login" on the edit form drops both. The pin is
the SHA-256 of the router certificate's public key (SubjectPublicKeyInfo) and applies to
https addresses only. Test connection signs in the way the form says (the chosen mode, with the typed
password or, in mode API token, the typed token), or with the stored credentials when
the field is empty, without storing anything. When a credential file is readable by
other users the page gives the chmod hint without the file's path; the path is in the
server log. Routers defined in
`kcc.toml` are read-only here.

Passwords, tokens and read-only passwords entered in this form are encrypted in the state
directory and are never shown again: an empty field keeps the stored secret, and the
form only says that one is stored. Changing the address, login or certificate check
needs the password (or the token) again and drops the read-only login unless it is
entered again in the same save; switching to API token needs a token and removes the
stored password, switching back needs a password and removes the stored token.
`kcc router add` and `kcc router edit` use the same sealed store for every
credential they take: the password (`--password-file`, `KCC_PASSWORD` or the hidden
prompt), a login token (`--auth token --token-file <file>`) and a read-only polling
login (`--read-login <name> --read-password-file <file>`). The files are input only and
can be deleted afterwards. `KCC_PASSWORD` supplies one secret per command: a command
that needs two secrets without files is refused. An edit seals its new secrets only for
a valid profile, and an edit that fails keeps the previous sealed secrets. Changing a router's address, login or certificate pin needs
its password or token again (`--new-password` or `--new-token`) and drops the read-only
login unless it is given again. Only the `password_file`, `token_file` and `read_password_file` paths in `kcc.toml`
stay under operator control and are read in place. Back up the master
key selected by `KCC_MASTER_KEY_FILE` separately from state; without it, restored sealed
credentials and encrypted backups cannot be opened.

A router's dashboard (`/ui/r/<router>`) shows host name, firmware, memory, internet and
WAN link state, WAN connections, radios and access points, the WAN traffic chart (the
last 30 minutes, kept in memory), the banner for changes applied but not saved to startup with Save to startup, and the
support-tier notice for documentation-based firmware, and the router's next scheduled
action when `kcc serve` has one. The firmware line says "Update
available" or "Up to date" once kcc has asked the router (`components check-update`, in
the background, at most every six hours per router and only while the router answers
its polls); until then it says "Not checked". A "Clients by segment" card counts the
clients the router attaches to each segment (from the same client list the Clients figure
counts; a client with no segment counts for none) and is left out when no client has one.
A Storage card lists up to six volumes of `show media` (label, used space with its share,
free space and size; the Storage page lists every one), and a Domain name card shows the
booked KeenDNS name and whether its addresses are up to date, or that no name is booked.
Both are read-only and refreshed with the other heavy items while the dashboard is open; a
read that fails shows "not available" in that card only.

## Clients

![Clients page](images/clients.png)

`/ui/r/<router>/clients` lists connected and registered clients with filters for
online/offline and wired/wireless. Row actions: register or rename, allow or deny
access, assign a connection policy or schedule, set priority, limit speed, wake-on-LAN, remove.

Under the table, Speed limits lists the limit of each limited client (by MAC address, with
its name, rate, upload rate and schedule) and the one limit every client the router has not
registered shares. A rate is a whole number of kilobits per second from 1 to 100,000,000; an
upload rate makes the limit asymmetric and a schedule makes it hold only then. Limit a client
(or Limit speed in a row's menu) sets or changes a client's limit, Edit and Remove change or
remove one; a removal reads the router again and refuses an address it lists no limit for,
so no other client's limit is ever removed. Each client's limit is verified in the running
configuration and in its own row of the router's configuration, found by the MAC address. On
the command line: `kcc clients speed-limits`, `speed-limit --mac <mac> --rate <kbit/s>
[--upstream <kbit/s>] [--schedule <name>]`, `remove-speed-limit --mac <mac>`,
`speed-limit-unregistered --rate <kbit/s>` and `remove-speed-limit-unregistered`; over MCP,
`kcc_clients_read` with `speed_limits` and `kcc_clients_write` with `speed_limit` or
`unregistered_speed_limit` (`remove: true` removes). All of them need Write. Setting the limit
of every unregistered client asks for the confirmation and runs inside the router's recovery
timer, as any change that can cut kcc off does (it is not known whether that limit covers
kcc's own path, and a limit that locks kcc out is rolled back by the timer); removing it does not.

Traffic by client (`/clients/traffic`, linked from the Clients page) ranks the clients that moved
the most traffic by received or sent bytes or speed (the first 100 rows at most) and, for a client
chosen by its MAC address, charts its traffic over time (the newest 600 samples). Names, MAC
addresses and addresses are shown only to a role that may read the router and are never logged.
Command line: `kcc clients traffic-summary --attribute rxbytes [--count 20] [--detail <0-3>]`,
`traffic-chart` and `traffic-series --mac <mac> --attribute rxspeed [--detail <0-11>]`; over MCP, `kcc_clients_read` with
`traffic_summary`, `traffic_chart` and `traffic_series`. They only read and need Read; a MAC
address the router does not list as a client is refused before a series is read.

## DHCP

`/ui/r/<router>/dhcp` has tabs for pools, static leases, current bindings and ARP
neighbours. You can edit a pool and add a static lease ("Make static" on a binding fills
the form). Each pool and each static lease has Remove, which asks for the pool's name or the
lease's MAC address typed back, removes only that row and reads the router back; a key the
router does not list is refused before anything is sent, and so is a pool that is the only
one serving a static lease. On the command line these are `kcc dhcp remove-static-lease
--mac <mac>` and `kcc dhcp remove-pool <name>`; over MCP, `kcc_dhcp_write` with
`remove: true`.

A pool hands out at most one DNS server: a second one is refused under the DNS field, and
an empty DNS field removes the pool's DNS server (`no ip dhcp pool <name> dns-server`). Add
pool refuses a name the router already has; edit that pool instead.

On the command line, `kcc dhcp pool <name> --begin <ip> --end <ip> --gateway <ip>` creates
or replaces a pool. `--gateway` is required (usually the interface's own address).
Replacing a pool the router already has also needs `--lease-seconds` and `--state`, so
they are not reset to 86400 and `on`; an omitted `--interface` or `--dns` keeps the pool's
own. A second `--dns` is refused with exit code 4.

## Segments

A segment is a separate network kcc builds as one unit: a VLAN, a bridge with its own
address, a DHCP pool, the switch ports and Wi-Fi access point that carry it, and a
connection policy. `/ui/r/<router>/segments` lists the segments kcc created on the
router: bridge, VLAN ID, address, DHCP range, NAT, whether new devices are allowed, Wi-Fi
access point, the ports carrying the VLAN and the connection policy. A segment that lost
some of its objects is marked Incomplete. kcc lists only the segments it created: it
records each one on the router and removes it as a unit, and it cannot tell which objects
belong to a bridge made elsewhere. Your other bridges and VLANs are on the Network page,
which the Segments page links to. The page explains this in a note above the list, with
the link, also when no segment exists.

Create segment builds a new one (VLAN, bridge, address, DHCP pool, ports, access point,
policy) step by step, rolling back finished steps, and the failing step when the router
accepted it but the read-back failed, if one fails. A stray description that starts with
`kcc-segment:` but isn't a valid record is skipped, not listed. Delete lists the router
objects that go and the ports that stay (only the segment's VLAN leaves them), and asks
you to type the router's ID. It deletes nothing if the segment changed after the
dialog opened. Incomplete segments delete what is left. Deleting needs the same Write
permission as creating.

Below the list, Segment options covers every segment of the router, not only the ones kcc
created. It shows and changes the multicast DNS relay (on or off, enforced), the IGMP proxy
(fast leave, a forced version) and, per segment, the IGMP role of its interface (upstream
faces the multicast source, downstream the viewers, fork also its own listeners), a speed
limit and a content filter (a profile or a preset); it also sets and removes the one PPPoE
pass-through pair and the IPv6 subnets (name, the segment's interface it is bound to, SLAAC or
DHCPv6, prefix length, delegated prefix, number). The name servers a subnet lists are shown,
but kcc does not set them: the command catalog types the addresses as a keyword. A change is
applied on the router now and is saved to the startup configuration only when you save the
configuration. A segment limit is for a bridge (a port is refused), and one on the segment kcc
reaches the router through asks for the same confirmation, inside the router's recovery timer,
as any change that can cut kcc off. A removal (a limit, a filter, a subnet, the pass-through)
names a row the router lists, or nothing is sent. A subnet is added as two changes, built and
verified first and bound to its segment second. A subnet that was there before is changed,
never removed. If a change fails after it may have sent its lines, kcc removes the subnet it
created, but only when the router lists it still holding the mode, prefix length, delegated
prefix and number that were set, not bound before kcc sent the bind and bound to no segment but
the one it was bound to, and nothing changed on the router after kcc took its state to check
that; it tells you whether the
subnet was not created, was created and removed again, was left alone because it is not the
one that was built (or somebody changed it meanwhile: look at it on the router), could not be
removed (then remove it on the router by hand) or may exist because the router could not be
read after the failure (check it). A build that failed before kcc sent anything (somebody
else changed the router meanwhile, for instance) removes nothing. A subnet somebody else made
that holds exactly what was set cannot be told from the one kcc built. Two windows stay open,
because the router has no create-if-absent and no conditional delete: a subnet somebody else
creates under the same name in the moment between kcc's last check and the router running the
build is overwritten by it, and if a line is then refused it is removed with the one kcc
built unless it holds another value (a bind to another segment, for one); and a change that
reaches the router while the removal is on its way is removed with the subnet. On the command
line: `kcc segments options`, `mdns`, `igmp-proxy`, `igmp-role`,
`pppoe-pass` / `remove-pppoe-pass`, `ipv6-subnet` / `remove-ipv6-subnet`, `speed-limit` /
`remove-speed-limit`, and `kcc dns filter-assign --interface <name> --profile <name>` (with
`--remove` to take it off); over MCP, `kcc_segments_read` with `read_options` and
`kcc_segments_write` with `mdns`, `igmp_proxy`, `igmp_role`, `pppoe_pass`, `ipv6_subnet` and
`speed_limit` (`remove: true` removes the last three and the pass-through), and `kcc_dns_write`
`filter_profile`.

## Network

![Network page](images/network.png)

The network area has tabs:

- **Interfaces** (`/network`): every interface with state, address and traffic; a
  Bridge members column lists the members of each bridge, and a WireGuard column shows a
  connection's status, peers online, freshest handshake and bytes received and sent (both
  read only, no key shown); a
  drawer shows details and a live traffic chart. Bring up or down, set the description
  or security level. Taking down the management interface is a risky change. The drawer
  of a DSL interface (KeeneticOS 5.2) also lists its xDSL error counters, downstream and
  upstream (`kcc interfaces dsl-stats <name>`, the `dsl_stats` read of `kcc_interfaces_read`); a
  router or firmware without the statistics shows that they are not available. The drawer
  of an Ethernet port also has Speed, Duplex, Flow control and Link aggregation: each
  names that one port, is read back from that port's own line and leaves every other
  port's settings as they are, and a port's setting returns to the router's default
  through the same dialog. A link change renegotiates the port, and a router lists its
  ports behind VLANs without saying which port carries kcc's connection, so every link
  change is a management change (confirmation; the fail-safe timer is optional). The port may be
  named by its name or by the number its row is keyed by.
  `kcc interfaces speed|duplex|flow-control|link-group` and `kcc_interfaces_write` with
  `speed`, `duplex`, `flowcontrol` or `link_group` do the same.
- **Internet** (`/internet`): WAN connections with priority order, default route,
  address mode (DHCP or static), MTU, identity and "connect via"; create and delete
  connections. A PPP connection's (PPPoE, L2TP, PPTP) password is set from its settings
  (Edit beside Password). On the connection kcc reaches the router through these are
  risky changes; the password dialog then explains the fail-safe timer and its Apply
  confirms it. On a router with KeeneticOS 5.2 a PPPoE connection's settings also show its
  Host-Uniq tag (the identifier it sends in PPPoE discovery frames, which some providers match the
  session by), with an Edit to set it (an even number of 2 to 64 hexadecimal digits, sent in lower
  case) or, with a blank value, to clear it: `kcc wan host-uniq-list`, `kcc wan host-uniq <name>
  <hex>`, `kcc wan host-uniq-clear <name>` and `kcc_wan_write` op `host_uniq` (`remove` clears it)
  with `kcc_wan_read` op `host_uniq` do the same. A wrong tag can stop the session, so on the
  connection kcc reaches the router through it is a risky change; the connection must be listed
  as a PPPoE connection under exactly that name. The Internet page also has a Connection type
  table of every interface with a priority, VPN connections included: each is Always on or On
  demand (kept down while a connection of higher priority is up, brought up when that one
  fails), with the seconds the router tries to connect (10 to 3600, default 600; KeeneticOS
  5.0 or later). Change type and Change connect time (blank returns the default) do what
  `kcc wan on-demand <name> on|off`, `kcc wan on-demand-timeout <name> <seconds>`,
  `kcc wan on-demand-timeout-reset <name>` and `kcc_wan_write` ops `on_demand` (`enabled`) and
  `on_demand_timeout` (`number`, or `remove`) do; `kcc wan on-demand-list` and `kcc_wan_read`
  op `on_demand` read them. The router ignores the type of an interface without a priority, so
  such an interface is not listed. On the connection kcc reaches the router through either change
  is a risky change.
- **Wi-Fi** (`/wifi`): radios, Wi-Fi networks, access points and connected devices; turn an
  access point on or off, hide the SSID, edit settings. The Wi-Fi password is set from an
  access point's settings (Edit beside Wi-Fi password): 8 to 63 characters, checked before
  anything is sent. A radio's settings also list its Wi-Fi standard and the options the router
  keeps in its configuration (transmit burst, explicit and implicit beamforming, uplink and
  downlink MU-MIMO and OFDMA, target wake time, spatial reuse) as On, Off or Router default,
  with an Edit for each option the router's firmware and your role allow (the options are
  offered per model only for the models the catalog lists; for another model every option is
  offered and the router refuses one it lacks); 256-QAM is shown only, and the Wi-Fi
  standard has no way back to the router's default from kcc. The Wi-Fi networks table lists the networks of the router's Wi-Fi system (a router
  without that component has none and the table is not shown): Settings shows the name,
  security, segment, bands and whether a password and an 802.11r key are set, and an Edit for
  band steering, fast roaming (802.11r), multi-link operation, client isolation, radio
  measurements (802.11k), WPS and the 802.11r mobility domain (four hexadecimal digits, empty
  removes it); the 802.11r key is a write-only dialog like the Wi-Fi password, with a button
  that removes it. Add a network asks for an id (letters, digits, `-` and `_`), a name (1 to
  32 bytes), a password (typed twice; 8 to 63 printable ASCII characters, or exactly 64
  hexadecimal digits, on the page, the command line and over MCP alike), the security and the
  segment. An id the router lists (up to letter case and leading zeros) or a name it lists is
  refused before anything is sent. The group, name, password, security, segment and bands go as
  one change that is read back, and the network is enabled by a second change only once that
  is verified, and that change is read back against everything the first set (of the password
  only that one is stored is checked); when a change fails after it may have sent its lines,
  the network is removed again if the router lists it with the name, segment and security that
  were set (or lists none of them, a bare group) and nothing changed on the router after kcc
  took its state to check that, and the page, the command and the MCP reply say whether
  the network was not created or is gone again, was created and removed again, was left alone
  because it is not the one that was built (or somebody changed it meanwhile: look at it on
  the router; the reply says whether it may be enabled), could not be removed (remove it on
  the router by hand; the reply says whether it may be enabled) or may exist because the
  router could not be read after the failure (check it). A change somebody else makes to
  another setting is kept when it lands before kcc's last refresh of the router's state, is
  removed with the network kcc built when it lands in the one request between that refresh and
  the enabling's own conflict check, and is not noticed later; a network somebody else creates
  under the same id in the moment between kcc's last check and the router
  running the addition is overwritten by it, and removed with it if a line is then refused: no
  client can close either, because the router has no create-if-absent and no conditional
  delete. Delete asks for the network's id and, when the network is bound to
  the segment that carries kcc's own connection, asks for confirmation (the fail-safe timer is optional); on the
  command line and over MCP it asks for no typed id.
  `kcc wifi network ...` and `kcc wifi radio-option` / `radio-standard` and the MCP tool
  `kcc_wifi_write` (`network_*` ops) do the same. The router's 802.11v setting and airtime
  fairness have no command kcc can validate and are not offered.
- **Wireless ISP** (the Wireless ISP table of `/wifi`): the router's own stations
  (`WifiMaster<n>/WifiStation<m>`) can connect to a provider's Wi-Fi network and carry the internet
  connection. Connect takes the station (one that holds no connection), the network name, the
  security (WPA2, WPA3, OWE or unsecured), the password typed twice where the security has one and
  an optional provider name. The connection is built down, read back and only then brought up; when a
  step fails, what the build set is cleared again, as long as the station still holds it and nobody
  changed it meanwhile (a description the station held before stays, or is put back when the
  provider name replaced it), and the message says what is left. Forget (typed station name) brings the
  station down and clears its network name, password, security and description. A station that may
  carry kcc's own connection to the router makes the change a management change: it asks for
  confirmation (the fail-safe timer is optional). WPS starts a push-button exchange, in which the
  station receives the access point's credentials, and WPS status shows what the router reports.
  The password is stored encoded by the router: the page shows only set or not set. kcc offers no
  scan for networks, because the router's command catalog has no scan command for a station.
  `kcc wifi uplink list|connect|forget|wps|wps-status` and the MCP tools `kcc_wifi_read` (ops
  `uplinks`, `uplink_wps`) and `kcc_wifi_write` (ops `uplink_connect`, `uplink_forget`, `uplink_wps`)
  do the same; the password comes from `--password-file`, `KCC_PASSWORD` or a hidden prompt on
  the command line and from the `secret` argument over MCP.
- **Wireless ACL** (`/wifi/acl`): every segment and access point the router lists has a type
  (disabled, whitelist, blacklist) and a list of client MAC addresses, which the router keeps
  whatever the type. Edit sets the type, Add client adds an address (a unicast MAC address in
  any letter case, refused when listed), Remove asks for the address typed back and Clear for
  the interface name; each is read back from that interface's own lines, so another access
  point holding the same address never stands in for it. Whitelisting or blacklisting, adding
  to a blacklist, and removing from or clearing a whitelist can shut a client out: on an
  interface kcc may reach the router through, they ask first and run inside the fail-safe
  timer. A whitelist over a list with no address shuts out every client of its interface, so
  setting one asks first and can run inside the fail-safe timer you ask for on any interface (`kcc wifi acl
  type` needs `--yes`, MCP `confirm`). Clearing sends one line per address and does not stop
  at a refused line: with three addresses, when the router refuses one of the three removals,
  the other two are gone, the refused one stays, and the page reports the router's refusal.
  `kcc wifi acl` and MCP `kcc_wifi_write` (`acl_type`, `acl_address`, `acl_clear`) do the
  same.

- **Wi-Fi monitor** (`/wifi/monitor`, linked from the Wi-Fi page): pick a radio, then see its
  channel utilization or the spectrum of one of its channels over time as a chart, or the list of
  its channels (each links to its spectrum). Utilization charts `load` or `valid`; a spectrum
  `active`, `dfs`, `load`, `radar` or `valid`. A series keeps its newest 600 samples. A router
  model that has no such chart says so. Command line: `kcc wifi channels --radio <radio>`,
  `utilization --radio <radio> --attribute load [--detail <0-3>]` and `spectrum --radio <radio>
  --channel <n> --attribute load [--detail <0-2>]`; over MCP, `kcc_wifi_read` with `channels`,
  `channel_utilization` and `spectrum` (`name`, `attribute`, `detail`, `channel`). They only read; the radio must be one
  the router lists, spelled exactly, and nothing is sent for one it does not.

A new password of a router account, a PPP connection or a Wi-Fi access point (Web, MCP
and CLI alike) is verified without reading it: kcc reads the stored, encoded value before
the write and requires it to have changed afterwards. A router that accepts the write but
keeps the old value fails with "verification failed" naming the setting (for example
`interface WifiMaster0/AccessPoint0 authentication wpa-psk`). The stored value of the same
password is always the same, so setting the password it already has fails the same way:
the stored value did not change. When the stored value cannot be read before the write,
nothing is sent. A first password, where none was stored, is checked for presence only.
- **Mesh** (`/mesh`): mesh members with check, update, restart and remove actions. Remove
  (`kcc mesh remove-member <id> --confirm-member <id>`, `member_remove` over MCP) sends
  `no mws member <id>`, which according to the router's manual leaves the member pending a factory
  reset. It is destructive: the router name is typed back, the id must be one the router lists, and
  the removal is reported failed while the router still lists the member (whether a real router
  drops it at once is not verified). The table
  shows each member's name, Model, Mode, IP address, MAC address, Firmware, Clients and
  Internet; a column the router doesn't report for a member reads Not reported. The
  Status column appears only when a member reports whether it is online (firmware 5.1.10
  doesn't). Below the members the page lists the settings of the mesh: shutting the Wi-Fi
  backhaul down and the conditional broadcast (`mws backhaul shutdown`, `mws auto-ap-shutdown`;
  switching either on is a management change that asks first and runs under the fail-safe
  timer, switching it off is a plain write), the automatic-update switch, channel and
  schedule (`components auto-update ...`) and each member's update channel
  (`mws member <id> update channel`), with a removal of a channel or schedule only where the
  router keeps one (removing what is not there is refused, nothing sent). The channel dialog
  offers what the router's `components list-sandboxes` names among the catalog's channel words
  (a write-class action of an assumed answer, so it runs as an audited change: only this dialog,
  opened by a role that can write, sends it; when the router lacks the command or fails it, the
  catalog's channel words are offered). `/mesh/log` lists the newest client moves between
  access points (`show mws log`, at most 1000 lines, read once and ended by kcc; a router that
  has not finished in 10 seconds gives the records it sent, marked as cut). On the
  command line: `kcc mesh settings|log|backhaul|auto-ap-shutdown|member-channel|
  remove-member-channel` and `kcc components auto-update|auto-update-channel|
  auto-update-schedule|reset-auto-update-channel|clear-auto-update-schedule`; over
  MCP `kcc_mesh_read` (`settings`, `log`), `kcc_mesh_write` and `kcc_components_write`. The
  update-channel list has no command and no MCP read. `mws backhaul shutdown` and the update
  schedule member are assumed from the catalog (the capture's `backhaul` was empty); a migration
  copies these lines like any other, except a member's update channel, which names that
  member's node and is held (included by number).

A dialog or a change that needs a value from the router (the current setting, the
interfaces or schedules to choose from, the names already taken) says why when that read
fails (see "When a page cannot read the router" above); nothing is preselected and nothing
is sent. This holds
on the network, routing, NAT and firewall pages alike.

### Network > Applications

- **Applications** (`/apps`): file sharing and media. One section for each application the router
  has: the SMB server (service, Automount, Map hidden files, Permissive, the shares and the
  users that may use them), WebDAV (Serve WebDAV, Permissive, who can reach it), the DLNA server
  (service, port, name, the folders it serves), the torrent client (service, ports, downloads
  folder, disk priority), udpxy (service, port, interface) and the printers (two-way communication
  and status polling of each). A router that lacks an application says so in its section; the
  KN-1811 on firmware 5.1 has no DLNA server, torrent client or udpxy. A change is applied on the
  router now and is saved to the startup configuration only when you save the configuration.
- Whatever opens files to more of the network is confirmed first and runs inside the router's
  recovery timer: starting or stopping the SMB, DLNA, torrent or udpxy service, switching on
  Automount, Permissive or WebDAV, a WebDAV level of `public`, a remote control open to the
  Internet, an interface to listen on, adding a share while the SMB server is Permissive and adding
  a folder while the DLNA server runs. The router's own web server settings are management changes
  in both directions, so every WebDAV change is. Removing a share or a folder, and
  returning a value to the router's default, are ordinary changes. A value that has no default in
  the router's command set (WebDAV's level, the torrent ports) has no Reset.
- A share has a name of one word (at most 64 characters, no spaces or quotes) and a place written
  `<volume>:/<path>`, with no spaces and no `..`; the description may hold spaces. kcc does not
  check the volume against the volumes the router lists. A share or folder the router prints with
  a name kcc cannot write (with a space) is shown but cannot be removed from kcc.
- Who may use file sharing is the `cifs` tag of a router user: grant it on the router users page.
  This page lists those users by name and never shows a password.
- On the command line: `kcc apps show | service cifs|dlna|torrent|udpxy on|off | switch
  <cifs-automount|cifs-map-hidden|cifs-permissive|webdav-enable|webdav-permissive|
  printer-bidirectional|printer-status-polling> on|off [--printer ID] | set <setting> <value> |
  reset <setting> | share add <label> <place> [--description TEXT] | share remove <label> |
  directory add <place> | directory remove <place>`; a management change needs `--yes`. Over MCP,
  `kcc_apps_read` (`state`) and `kcc_apps_write` (`service`, `switch`, `setting`, `share`,
  `directory`; `remove: true` returns a setting to its default and removes a share or a folder;
  `confirm: true` for a management change).

### Network > IntelliQoS and Application filter

- **IntelliQoS** (`/qos`): the IntelliQoS switch, the priority of each traffic category the router
  lists (Set, Reset), the analyser's memory watcher and debug log, the upstream rate limits of
  Smart Queue Management (Add a limit, Remove) and the traffic monitor. A limit is a number in the
  router's unit from 1, or Automatic; setting one is a management change, so it asks for the
  confirmation and can run inside the fail-safe timer you ask for, because a limit on the connection kcc
  uses can cut it off. The traffic monitor lists the clients the analyser knows with what each
  received and sent, 25 at a time, and the analyser's counters. Nothing here is saved to the
  startup configuration until you save the configuration.
- **Application filter** (`/filter/applications`): the profiles and the clients and segments they
  are assigned to. Create rule builds a profile with a kind (Block, or Allow only), an optional
  description and schedule and application and group rules, given by the short names in the
  router's tables (separated by spaces or commas); a name the router does not list is refused
  before anything is sent. The profile is built and read back first and switched on as a second
  change when you tick the box (firmware 5.1 and later; the router has no line that switches a
  profile off again). When a change fails, kcc removes the profile again only if the router still
  lists it holding what kcc set, and the outcome says what is left on the router. Edit changes
  one thing of a profile; Remove removes a profile no client or segment uses. Assign to a client
  takes a MAC address and a profile the router lists; Assign to a segment takes an interface the
  router lists and is a management change when that segment may carry kcc's connection. A
  whitelist with no rules is not assigned, since it would block everything, and an assigned
  profile is not edited into one: switching it to Allow only, or removing its last rule, is
  refused. Editing a profile that is assigned to a segment takes the same risk as assigning it,
  since the filter acts on every client behind the segment. A profile name is one word of at
  most 64 characters, because the catalog validates a command word by word and accepts no quoted
  word; a profile the router lists under another name is shown, but cannot be changed from kcc.
- On the command line: `kcc ntce show | status | table <applications|groups|groupsets|attributes|
  oses> [--offset N] [--limit N] | hosts [--offset N] [--limit N] | qos on|off | qos-priority
  <category> --priority N | --reset | analyser memory-watcher|debug on|off | upstream-limit
  --interface I --direction input|output --rate N | --auto | remove-upstream-limit ... |
  profile add|edit|remove ... | assign host|remove-host|interface|remove-interface ...`; over MCP,
  `kcc_ntce_read` (`configuration`, `status`, the tables and `hosts`, with `cursor` and `limit`)
  and `kcc_ntce_write` (`qos`, `qos_priority`, `analyser_flag`, `upstream_limit`, `profile_add`,
  `profile_edit`, `profile_remove`, `assign_host`, `assign_interface`; `remove: true` removes).
  All of them need Write, and an upstream limit, a segment assignment and an edit of a profile
  that is assigned to a segment also need `confirm` when the segment may carry kcc's connection.

### Network > Keyword filter

KeeneticOS 5.2 can block the domains that contain the keywords of a keyword group
(`object-group fqdn-keyword`, listed read-only on the page). The page `/filter/keywords` needs the
router's Domain keyword filtering component (`keyword-filter`); on a router without it the page says so
and offers nothing, and every command is refused before a request.

- A **profile** names one keyword group, an optional schedule and a description, and is switched on or
  off. Create profile builds it (description, group, schedule) and reads it back, then switches it on
  as a second change when asked; a failure removes it again only while the router lists it holding what
  was set, and the outcome says what is left. Edit changes one of the four; Remove deletes a profile
  that no client or segment is assigned. A profile name and a group are one word of at most 64
  characters, a group exactly as the router lists it.
- An **assignment** gives a profile to a client (a MAC address) or a segment (an interface the router
  lists); assigning to a segment, taking an assignment from one, and editing a profile that is assigned
  to one are management changes when that segment may carry kcc's connection. A client's assignment is
  replaced under the spelling the router has, and removed by naming the client, never all of them.
- On the command line: `kcc hotspot filter show | add NAME [--description T] [--object-group G]
  [--schedule S] [--enable] | edit NAME description|clear-description|object-group|
  clear-object-group|schedule|clear-schedule|enable|disable ... | remove NAME | assign
  host|remove-host|interface|remove-interface ...`; over MCP, `kcc_ntce_read` `keyword_filter` and
  `kcc_ntce_write` `keyword_profile_add`, `keyword_profile_edit`, `keyword_profile_remove`,
  `keyword_assign_host`, `keyword_assign_interface` (`remove: true` takes an assignment away). All of
  them need Write.

### Network > Phone station, Phone lines and Call history

- **Phone station** (`/phone`): the telephony service's state, the DECT base (PIN, polling), each
  handset (name, profile) and the settings of parallel calls, the phone timers, dialling, the phone
  book and the call history. Every row names an option by the router's own command words and shows
  what it is set to; Change opens a form for the values it takes (a number field with the
  option's range, a text field with its length, or a list of the router's keywords), Switch on and
  Switch off confirm, and Reset returns an option to its default. A switch the router has no
  command to switch off (the DECT encryption and repeater switches, a handset's deny flags) is
  shown read-only. A change is applied on the router now and is not saved to the startup
  configuration until you save.
- **Phone lines** (`/phone/lines`): one panel for each SIP line (account, registration, media,
  forwarding and do-not-disturb, dial rules and switches), for each phone port, and for the
  settings every SIP line shares. Add a SIP line asks for an id, the account name, the password
  (typed twice, never shown again), the provider's domain and optionally a name, an outbound proxy
  and a transport; the line is built disabled and read back, and enabled as a second change when
  you tick the box. A failed addition removes the line again only if the router still lists it
  holding what kcc set, and the outcome says what is left. Remove takes a line away with
  everything it holds. A password is shown as Set or Not set and is changed by typing a new one.
  Each SIP line panel also has an **Incoming call filter**: the blocked and the allowed numbers of
  the line, each with Edit and Remove, and Add a number. A number is digits with an optional leading
  `+`, at most 32 characters; the list must still fit the 128 bytes the router's option takes. The
  numbers are private (nothing of them is logged). The switches that make a list count
  (`enable-blacklist`, `enable-whitelist`, `enable-whitelist-phonebook`) are rows of the Dial rules
  group. The router's phone book is read on the Call history page; the router's commands cannot add,
  edit or remove one contact, so kcc does not.
- **Call history** (`/phone/history`): the router's calls and its phone book, 25 rows at a time,
  with the members the router gives for each row. They are private: nothing of them is logged.
  Clear the call history deletes every call, needs the Destructive permission and the router's
  name typed, and cannot be undone.
- On the command line: `kcc nvox show | status | options | calls [--offset N] [--limit N] |
  contacts ... | set <key> [--item I] <values...> | reset <key> [--item I] | line-add <id> --login L
  --domain D [--name N] [--proxy P] [--transport T] [--enable] | line-remove <id> | clear-history |
  filters | filter-add <blacklist|whitelist> <line> <number> | filter-edit <list> <line> <from> <to> |
  filter-remove <list> <line> <number>`;
  a credential is read from `--password-file`, `KCC_PASSWORD` or a hidden prompt, never from the
  command line. Over MCP, `kcc_nvox_read` (`configuration`, `options`, `status`, `calls`,
  `contacts`, `call_filter`, with `cursor` and `limit`) and `kcc_nvox_write` (`option`, `line_add`,
  `line_remove`, `history_clear`, `filter_add`, `filter_edit`, `filter_remove`; `reset: true` returns an option to its default; `secret` carries
  a credential and is never returned). All of them need Write; the DECT PIN also needs `confirm`,
  and `history_clear` needs Destructive and `confirm`.

## Routing

The Routing section has tabs for static routes (IPv4 and IPv6, add and remove), the
routing table, and connection policies (create, description, permitted interfaces and
their order, multipath, delete; an empty description clears it). On KeeneticOS 5.2 a policy
also lists its routes by domain list (the domain list, the interface or gateway, `auto` and `reject`), with
an Add DNS route entry in its Actions menu and Remove beside each route, and the tab ends with a VRRP
tracking panel: the tracking objects with what they watch, their state and the VRRP groups they are
attached to. Add tracking object creates an object (it watches an interface, or combines other objects);
Attach puts it on a VRRP group with a decrement (1 to 255) that is taken off the group's priority while the
object is down, and Remove beside an attachment takes it off. Attaching, detaching and removing an object a
group has attached are management changes: kcc asks for confirmation and runs them under the router's
recovery timer, since they can move the group's address to another router. Add route sends the
route in the form the router stores it: the IPv4 network without host bits and every
address in canonical form, so `198.51.100.7` with mask `255.255.255.0` is added as
`198.51.100.0`, and a route the router already has is refused whatever its spelling.
The static routes tab lists the routes the router is
configured with (not the routing table, which has its own tab), each with the router's
note. Removing a route runs
a guard: kcc checks that the exact route line is gone from the running configuration, and
if the router clears more than the one route, it puts every static route back from the
running configuration and says so. A route the router does not list is refused before
anything is sent (404 on the page, exit code 4 on the command line, `validation_failed`
over MCP). On the command line and over MCP a route may be named by some of its members
(`kcc routes remove --destination ... --mask ... --gateway ...`): it must be the only
configured route that has them, the line sent is that route's whole key, and a key that
names more than one route is refused the same way, nothing sent.

## NAT and port forwarding

`/ui/r/<router>/nat` lists port forwards (add, remove) with the router's note and whether
a rule is switched off, NAT interfaces (add, remove) and
the active connection table. Every rule has Remove, whatever form the router keeps it in:
from an interface or from an address and mask, to an address, a registered host or an
interface, with or without a protocol and ports. `kcc nat remove-forward` and
`kcc_nat_write` (`op: forward`, `remove: true`) name the same whole row (`--to-address`,
`--to-host` or `--to-interface`, and `--network`/`--mask` instead of `--interface`).
Removing a rule or an interface the router does not list is refused before anything is
sent, like a route, and so is removing a forward that another listed forward extends (the
same forward with a translated port, say), since the router may remove both: remove the
longer one first. A forward another client adds between kcc's read and its send is not covered,
because an unseen row cannot be compared. The router answers with the whole table whatever it is asked for, so kcc
reads it once and shows it 200 connections a page; sorting and the filter apply to the page shown.
The page's IPv4 and IPv6 connection tracking views (`/nat/conntrack/ipv4|ipv6`, `kcc nat
conntrack ipv4|ipv6`, `kcc_nat_read` `conntrack_ipv4|conntrack_ipv6`) show the router's
tracking tables the same way, 200 a page: the IPv6 table is read from its captured text
shape; the IPv4 table is an assumed shape, and a line kcc cannot read is counted and
never shown.

## Firewall

![Firewall page](images/firewall.png)

`/ui/r/<router>/firewall` shows the IPv4 access lists with their rules, the interface
bindings and UPnP redirects. You can add, remove, move, enable or disable rules, set a
rule's description or schedule, and bind or unbind a list. A change that touches the
interface kcc reaches the router through is a risky change.

`/ui/r/<router>/firewall/ipv6` is the same for IPv6 (5.1 firmware only; an older router shows a
note): the rules of every IPv6 list, `.../firewall/ipv6/bindings` the lists applied to interfaces
and `.../firewall/ipv6/upnp` the pinholes UPnP clients opened (read only). A rule's source and
destination are `any`, an IPv6 address or a prefix such as `2001:db8::/32`, with an exact port or
a port range for TCP and UDP. A list is created by its first rule and applied to an interface as a
change of its own, so a rule filters nothing until its list is applied. kcc refuses before
anything is sent a list or an interface the router does not list (with exactly that spelling), a
rule the list has already, and an addition or removal that another listed rule extends (the
read-back could not tell them apart); the same goes for a pinhole that another pinhole begins with. A rule the page cannot
express (another port operator, an ICMP message, a numbered protocol) is listed by its stored
words and cannot be removed here. The same changes are `kcc firewall ipv6 ...` and the MCP tool
`kcc_firewall_write` (`ipv6_rule`, `ipv6_binding`).

`/ui/r/<router>/nat/ipv6` lists the IPv6 pinholes (`kcc nat ipv6 pinholes`, MCP `kcc_nat_read`
`ipv6_pinholes`) and opens or closes one (`kcc nat ipv6 pinhole`, `kcc_nat_write`
`ipv6_pinhole`): a host named by its MAC address, optionally a protocol, an interface and ports.

## DNS

![DNS page](images/dns.png)

`/ui/r/<router>/dns` has tabs for upstream servers (plain, DNS over TLS, DNS over
HTTPS), filtering (engine, profiles, assignments, intercept), static records, FQDN
lists and DNS routes. A custom filter profile has a Remove in the Profiles panel
(`kcc dns remove-filter-profile <name>`; over MCP `kcc_dns_write` with `filter_profile`, `name` and
`remove: true`): the profile's name is typed back, a profile that a client or an interface is still
assigned is refused, and `no dns-proxy filter profile <name>` is read back from the running
configuration. The filtering tab lists
the preset or profile the router assigns to each client (from the `dns-proxy filter assign
host` rows) and removes one: a typed confirmation, then `no dns-proxy filter assign host
preset|profile <mac>`, read back as that client's row of that kind gone, and only for a
client and filter the router lists. `kcc dns filter-assign --remove --host <mac>
--preset|--profile <name>` and `kcc_dns_write` (`op: filter_profile`, `client`, `preset` or
`profile`, `remove: true`) do the same. The profile rows are assumed (the capture holds
presets only). The application filter (`ntce filter assign host`) is not offered.

The Servers tab lists the three kinds of server in one table, each with its protocol and
further arguments: DNS-over-TLS and DNS-over-HTTPS servers as the router's configuration
holds them, then the plain servers. A role that may change a kind of server sees a Remove
action on each row of that kind. It opens a confirmation that asks you to type the server's
address (or, for DNS over HTTPS, its URL) back; a mistyped entry is asked again and nothing
is sent. kcc then sends a removal that names only that entry, reads the router back and
says so if the router still lists it or its answer cannot be read ("The router answered but
did not apply the change"). The change is applied on the router now and not saved to the startup configuration until you save. A
server the router does not list (for example one removed in the meantime) gets a plain 404
page ("not found") and nothing is sent. `kcc dns remove-https-upstream`,
`remove-tls-upstream` and `remove-name-server` and the `remove` flag of `kcc_dns_write` do
the same; they refuse a server the router does not list before sending anything.

Each static record, domain list, list entry (an included or excluded domain) and route by
domain has a Remove action for a role that may change it. It asks you to type the record's
or entry's domain, or the list's name, back before it sends anything; a mistyped entry is
asked again. A key the router does not list gets the same plain 404 page and nothing is
sent. kcc reads the router back by the entry's own key and says so if the entry is still
listed or the answer cannot be read, and the change is applied on the router now and not saved to the startup configuration until you save. A route without an interface (one added with a gateway only, from the command
line or over MCP) has no Remove, and the command line and MCP removals need its interface,
so kcc cannot remove it. Add route takes a list, an interface (required on the Web), a
gateway and the `auto` and `reject` options; `kcc dns route` and the `route` operation of
`kcc_dns_write` also take a gateway without an interface. The Domain lists tab shows every
list the router holds, with its description and its included and excluded domains.
`kcc dns remove-static-host`, `remove-fqdn-group` (the whole list, or one `--include` or
`--exclude` domain) and `remove-route --interface` and the `remove` flag of `kcc_dns_write`
name the key instead of asking for it to be typed back, and refuse a key the router does not
list before sending anything; over MCP the removal of a whole list takes no `enabled`,
`description` or `value`.

## VPN

`/ui/r/<router>/vpn` lists VPN client connections (turn on or off, delete) and VPN
servers (service state, address pool, DNS, IPsec; the IPsec rows show the virtual IP of
each crypto map by name). Delete removes VPN client interfaces only; any other interface
is refused. WireGuard connections can be created or imported from a `.conf` file. A
`.conf` problem is reported by line number only, never with text from the file. The ASC
command takes at most 16 values, each sent quoted. The import sends the file's private key, preshared keys
and obfuscation keys to the router and verifies that the router reports each one; a file
without a private key gets one the router generates. kcc reports which fields of the
file it didn't send (address, DNS, ASC). Peers of a WireGuard tunnel are listed and
added on their own page, each with its name, state, endpoint, allowed addresses,
keepalive, last handshake and traffic as the router reports them. Each peer and the
router itself are listed by their whole public key, which you can copy to configure the
other end. A peer is edited from its row: the dialog shows the peer's current allowed
addresses as a comma-separated list, and applying it makes the peer's allowed addresses
equal that list (an address you add is added, an address you delete is removed, an
unchanged list sends nothing, and an empty list is refused: remove the peer to take every
address away). The endpoint field shows the endpoint the router has, a host name included;
left as it is, it sends nothing, and a new endpoint has to be an IP address and a port.
Deleting an address is a change like removing a route: it
needs the Write permission and no router ID, and the dialog's Apply is its confirmation. An
address the router reports in a form kcc can't remove (IPv6, a mask with gaps) has to stay in
the list. kcc finds the peer again on the router before it sends anything: if the router no
longer lists that key, the dialog says so and nothing is applied. A peer's preshared key is
shown as set or not set and is set in its dialog (left empty, the peer keeps its key); it is
written with the change in one request, and where that change would first ask for a confirmation
the dialog refuses the key under its field instead of losing it. A role that holds RevealSecrets
on the router sees a Reveal keys action in the This router panel of the peers page: it asks the
router again and shows the connection's private key and each peer's preshared key in its own dialog
(a POST with the CSRF token, `Cache-Control: no-store`, an audit entry `web.wireguard_reveal`
that names the router and the connection and never a key); closing the dialog removes the keys
from the page, and without the permission the page keeps Set and Not set and has no such action.
A key the router does not report, or a peer it lists twice, shows no value. A peer
is removed from its row, which asks for a plain confirmation showing the peer's whole public
key (the Write permission, like a route or a port forward; deleting the connection itself
stays destructive), or with `kcc vpn remove-wireguard-peer <tunnel> --public-key <key>` or
`wireguard_peer` with `remove: true` over MCP; a key the router does not list is refused
before anything is sent. One allowed address is removed by editing the peer's list on the Web, or
with `kcc vpn remove-wireguard-allowed-ip <tunnel> --public-key <key> --address <a> --mask <m>` or
`wireguard_allowed_ip` with `remove: true` over MCP; an address and mask the peer does not hold, as
the router spells them, are refused before anything is sent. Client types other than
WireGuard have no create form here (PPTP, L2TP and SSTP connections are added on the Tunnels tab),
but their credentials can be set: the password of an L2TP/IPsec, PPTP or SSTP connection, the
IPsec key of an L2TP/IPsec connection, and the pre-shared key and XAuth password of an
IPsec connection's profile (row actions). On the servers tab, Set pre-shared key sets
the IPsec/IKEv2 server's IKE key, and Set an account's password sets the password a
router account uses with the PPTP/L2TP, SSTP and OpenConnect servers. A server the router
has no settings for (for IPsec/IKEv2, no crypto map; for the others, no configuration
node) shows a Not configured pill instead of a state. A server's address pool shows two
rows, First address and Number of addresses.

A WireGuard server (an interface bound with `wireguard-server interface`) shows its listen port and,
for each client peer, how the peer is routed: all traffic, or local and custom networks only (the
Servers tab, `kcc vpn-server wireguard-listen-port <interface> <port>` and `kcc vpn-server
wireguard-peer-routing <interface> <public-key> <all-traffic|local-and-custom>`, the operations
`wireguard_listen_port` and `wireguard_peer_routing` of `kcc_vpn_servers_write`; the interface, the
peer's whole public key and the port are listed first, and a value the server already has, or a
port another server has, is refused). Changing the listen port is a management change: the remote clients reach the router on that
port, so the change is confirmed and can run under the fail-safe timer you ask for. The routing mode is derived from
the peer's IPv4 default range (`0.0.0.0 0.0.0.0` among its allowed addresses); IPv6 ranges are not
written by kcc. A peer's public key is shown whole; no private or preshared key is read here.

### Importing an OpenVPN or WireGuard connection (KeeneticOS 5.2)

A router on KeeneticOS 5.2 makes an OpenVPN or WireGuard connection from a profile it fetches
itself. Add tunnel on the Tunnels tab (kinds OpenVPN and WireGuard, with the profile address in
the Profile address field), `kcc vpn import <openvpn|wireguard> <name> [--up]` and
`kcc_vpn_clients_write` op `tunnel_add` (kind `openvpn` or `wireguard`, the address in `peer`) take
the interface name (`OpenVPN0`, `Wireguard1`: the kind's prefix and a number), the address and
whether to bring the connection up. The address can carry an access token, so kcc treats all of
it as a secret: the Web field never shows it again, the command line reads it from
`--password-file`, `KCC_PASSWORD` or a hidden prompt and never from an argument (a process list
would show it), and it is in no plan, log line, audit entry, error, tool result or page. It must be an `http` or `https` address of at most 256 characters, made of
URL characters only, with no user name or password, and with a port from 1 to 65535 when it names one. The router fetches
from its own network, so the host cannot be `localhost` or a name below it, the router's own address, or a
loopback, unspecified, broadcast or multicast address, however it is spelled (`2130706433`, `0x7f.1`, `[::ffff:127.0.0.1]`, a
trailing dot). Private addresses (link-local, private RFC 1918, carrier-grade, unique-local) are accepted. kcc resolves no name, so a name that points at a loopback or unspecified address is not recognized;
anything refused is refused before a request. The connection is imported down, read back, and
brought up only when you ask, as a second change. A name the router already lists, spelled exactly
as the router spells it and of the same kind, is imported over: its keys and peers are replaced, so
the import is a destructive change (the router's name typed in the Web, `--confirm-destructive` on the
command line, `confirm` over MCP) and a management change where the connection may carry kcc's own. A
failed import that made the connection removes it again, but only while the router lists it
holding what the import left; one that went over a connection that existed before is never removed,
and the message says it may have been replaced. kcc does not read what the router fetched: the
keys and peers it holds are shown as the VPN list shows any WireGuard connection (a private key
only as set, the public keys whole). The router's own answer to the import is the only
evidence that the profile was read: when the connection existed before, the read-back shows only
that it is still there. The import command is not migrated: the interface it made is.

### Tunnel connections

The Tunnels tab (`/ui/r/<router>/vpn/tunnels`, `kcc vpn tunnel-list`, `kcc_vpn_clients_read` op
`tunnels`) lists the PPTP, L2TP, SSTP and OpenVPN connections and the IPIP, GRE, EoIP and
IPv6-in-IPv4 tunnels of the router with their kind, state, login and whether a server or far end
and a password are set; neither is ever shown. Add tunnel (`kcc vpn tunnel-add <kind> <name>
--peer <server or far end>`, `kcc_vpn_clients_write` op `tunnel_add`) takes the kind, a name made
of the kind's prefix and a number (`PPTP0`, `L2TP0`, `SSTP0`, `IPIP0`, `Gre0`, `EoIP0`,
`IPv6in40`), the server of a PPP connection or the IP
address of an IP tunnel's other end, and for a PPTP, L2TP or SSTP connection a login and a
password (typed twice in the dialog; from `--password-file`, `KCC_PASSWORD` or a prompt on the
command line, `secret` over MCP). An IP tunnel can take a near end (`--source`, an IPv4 address
or an interface the router lists), an address and mask of its own interface and, for EoIP, its
number. Every value is checked once, before anything is sent, by the same planner for the Web, the
command line and MCP. The router runs every line of a batch whatever an earlier one did, so the
connection is built down as one change, read back line by line (the server and the password as
stored and different from what was there), and only then brought up, when you ask, as a second
change; a change that fails is followed by the removal of the connection, but only when the router
still lists it holding what the addition set, and the message says exactly what is left. The server
and the far end are configuration the router prints in clear: kcc keeps them in protected storage
while it works and never in a log line, an audit entry, an error or a tool result; the VPN
connections list, `kcc vpn list`, `kcc_vpn_clients_read` op `interfaces` and a raw read of
`show interface` or `show rc interface` show a PPP server as set, or as `<redacted>`. A KN-1811 on 5.1
does not have the `tunnel` commands (they need the IPIP, GRE or EoIP component), so adding an IP
tunnel there is refused before any request. A PPTP or L2TP connection is also listed as a connection on the Internet page (its kinds include PPTP and
L2TP); it is added and removed on the Tunnels tab. Bringing a
connection up or down and removing it (`tunnel-enable`, `tunnel-remove`, `tunnel_switch`,
`tunnel_remove`) name it exactly as the router lists it, so another letter case or a number the
router does not list is refused with nothing sent. Removing a connection is classified as
`kcc vpn delete` classifies it: destructive (the router's name typed in the Web, `--confirm-destructive` on
the command line, and a role that may destroy where the surface checks it); only the removal that undoes
a failed addition runs under the addition's own write permission. Bringing a connection up or down is a
write, as `kcc vpn enable` is. They are
management changes (confirmation; the recovery timer is optional) when the connection may carry kcc's own
connection, and so is adding a tunnel with an address of its own interface.

## System

![System page](images/system.png)

`/ui/r/<router>/system/...` has tabs:

- **General**: host name, description, time zone, NTP server, restart, factory reset.
  Host-name, description and time-zone changes are verified by a fresh read. Their
  simulator projection is documentation-derived; the real firmware shape is unconfirmed.
  The router options panel below them has the caption template, the CDN mode, zRAM, the
  hardware and software accelerator engines, the connection tracking limits and the
  operating mode (read only). Each option has an Edit dialog; the caption and the limits
  that have a value of their own also have a Reset that returns them to the router's
  default after a confirmation, and zRAM, an engine and the lockout are switched off in
  their own dialog. The CDN mode, zRAM and the accelerator apply when the router
  restarts: the page, `kcc` (the `restart_required` member of `--json`, and a line on
  stderr) and the MCP result (`restart_required` and `notice`) say so after the change, and
  kcc never restarts the router by itself. The maximum number of tracked connections has no
  reset (the router documents no `no` form for it) and is refused below 4,096, a table
  that small would drop new connections, kcc's own included; the CDN mode returns to its
  default by choosing Automatic.
  `kcc system options|caption|cdn|zram|accelerator|conntrack` and `kcc_system_write` /
  `kcc_system_read` do the same.
- **Security** (`/system/security`): the brute-force lockout policy of the web interface, SSH, Telnet, FTP
  and the VPN server (failed sign-ins, lockout minutes, observation minutes, and on KeeneticOS 5.2 the sources
  blocked now, blocked per hour, tracked now and blocked in total), with Edit and Reset (the router's own default policy: 5 failed sign-ins, 15 minutes, 3 minutes;
  Reset never switches the protection off, and no kcc surface does), and on KeeneticOS 5.2 the router's configuration backup. A policy decides
  who may keep trying to sign in, so each change, a Reset included, asks first and runs under the recovery
  timer; set all three numbers together, within the ranges of the router's CLI manual (web interface, SSH and Telnet
  4 to 20 failed sign-ins, FTP 3 to 20, VPN server 2 to 20; lockout 1 to 60 minutes, VPN server 1 to 120;
  observation window 1 to 10 minutes, VPN server 1 to 20), and mind that a low threshold or a long lockout can
  lock you out. The connection limits panel shows the router's protection against connection floods (on or off,
  whether it is blocking now, the connections from outside, from the home network and in total where the router
  counts them, and the table size); its settings are on the General page (`kcc system conntrack`). The router's
  own Security Log view is not offered. The backup panel shows whether a backup password is set (the
  password itself is never shown), sets it while none is (Clear it first to change it), writes the encrypted
  backup image to a new file on a USB or other user volume (the file holds the whole device configuration:
  keep it private), and, while a restored configuration waits, discards it or applies it (the router restarts,
  so its name is typed). Restoring an image is not offered. `kcc system lockouts|lockout|backup-status|
  backup-password|backup-image|backup-discard|backup-commit` and the `lockout` and `backup_*` operations of
  `kcc_system_write` / `kcc_system_read` do the same; an older firmware lists the policies without counters and
  has no backup panel. A migration copies the lockout policies and leaves the backup password and state on
  the source.
- **Router users**: router accounts and their tags; add (with an optional password),
  set a password, and delete. These are risky changes that can run under the fail-safe timer you ask for.
  kcc refuses to delete the accounts it logs in with (the profile's login and its
  read-only login), to change their passwords or to remove their tags: change such a
  password on the router, then enter it in kcc with Edit router. An API token profile
  names no login, so kcc cannot tell its own account there and refuses every password
  change, tag change and deletion of a router account. When the router cannot be read
  to check whether an account, component, medium or KeenDNS name exists, the change
  says why (no answer, a timeout, a refused sign-in, kcc's outbound policy, an HTTP
  error, a router error, a missing feature, an answer too large to show or one kcc
  cannot read) and sends nothing.
- **Services**: turn router services on or off. kcc refuses to move, close or redirect the
  HTTP or HTTPS listener that its own router address uses; change it on the router, then
  the address in kcc.
- **Components**: installed components; check for updates, queue installs or
  removals, commit (a background job that reboots the router). The job completes only
  after the router went down and came back with every queued change in place, and fails
  when the router comes back without them or does not restart within 15 minutes.
- **Storage**: attached media, one row per medium (a medium with several partitions lists
  each partition's label, file system and sizes in its row); eject; Prepare for Entware (see below). Ejecting or
  initializing the drive Entware runs from asks a second time.
  **Files** (`/system/storage/files`) lists a volume or a folder (500 rows at most), makes a
  folder, removes an empty one, copies a file and erases a file; erasing or copying needs the
  destructive permission and the router name typed, and a copy to a name the folder already
  lists is refused (erase the old file first, which is read back). Erase and copy (and removing a folder) reach user storage only: a path whose volume is not a medium `show media` lists (`flash:`, a case variant of a listed volume), or in which any name, with its case folded, starts with `startup-config`, `running-config`, `default-config` or `firmware`, is refused before anything is sent, on the Web, the CLI (exit 10) and MCP (`conflict`); this holds for the source of a copy too. Listing and viewing are not bound by this. A file's text is shown only to a
  role with the destructive permission, deliberately: a file can hold anything (a password hash, a
  private key, a token), and only the secrets of configuration text are replaced, so a role that may
  only write cannot read it. The text is cut at 64 KiB. **Permissions** (`/system/storage/access`) sets the
  access of a router user to a folder (forbidden, inherited, read, read/write or write) and removes
  a row. Names are letters, digits, dots, hyphens, underscores and plus signs; the router must list
  the folder and the user with the spelling you give. `kcc storage files|view|mkdir|rmdir|erase|copy|access|access-set|access-remove`
  and `kcc_storage_write` / `kcc_system_read` do the same. These commands have only been run
  against kcc's fake router: their shapes are assumed (see the backlog).
- **Entware**: whether the router can run Entware, its settings, and its drives; the
  guided setup, the SSH access and the packages and services are described under
  [System > Entware](#system--entware) below.
- **Schedules**: create schedules and their actions, and remove a schedule (the name typed
  back; refused while a client, a rule or an access point still names it). The Web page lists
  each schedule's configured actions, each with its own Remove. An action's days are the
  router's list: numbers from 0 (Sunday) to 6 (Saturday) separated by commas, or `*` for every
  day (`kcc schedules action night start --hour 7 --minute 0 --days 1,2,3,4,5`; over MCP `at`
  is the minute and hour and `days` the list). `kcc schedules remove <name>` and
  `remove-action`, and `kcc_schedules_write` with `remove: true`, remove the same; an action is
  removed by the action, minute, hour and days exactly as the router lists them.
- **KeenDNS**: book or drop a name, set the access level, publish web applications. The page
  lists the published web applications with who may reach each from the Internet (nobody,
  anybody, or anybody who signs in with a router account: `ip http proxy <name>
  security-level private|public` and `auth`), changes that mode (a management change: it
  asks first and can run under the fail-safe timer you ask for), adds an entry (a destination and two options, as
  the Add button, `kcc keendns add-proxy` and `proxy_add` do), changes its destination and
  options (`kcc keendns set-proxy`, `proxy_options`) and removes it; an entry the router
  does not list under exactly that spelling is refused for a change and an entry it lists in any
  letter case for an addition, nothing sent. An addition builds the entry and reads it back before it
  publishes it, and removes it again if a line fails and the router lists it holding no more than
  the addition set. A mode is two changes, read back in turn: an
  entry is protected before it is published and closed before its protection is removed, so a
  refused line never leaves it more exposed than it was, and the page, the command line and
  MCP say what is left. The other entries' lines are read back as they were. Booking can take over a name another router
  released: the booking dialog takes the transfer code in a write-only field, and `kcc
  keendns book --transfer-code` reads it from `--password-file`, `KCC_PASSWORD` or a hidden
  prompt, never an argument; over MCP `book_name` takes it as `secret`. The code never
  reaches a reply, the audit log, a request record or a log line (checked at TRACE, the most
  verbose level). To hand a name to another
  router, the page's Get transfer code (and `kcc keendns transfer-code`) asks the router
  for a code (`ndns get-update`, an assumed command and reply whose effect beyond the code is
  not known: it may also refresh the registration) and shows it once to a role
  holding `Write` and `RevealSecrets`. It asks first, with a confirmation dialog on the page
  and `--yes` on the command line, until the command has been run once on a test router; the
  command line prints the code once on stdout; no MCP tool issues one. On the command line: `kcc
  keendns access|set-access|add-proxy|set-proxy|remove-proxy`.
- **Dynamic DNS** (`/system/ddns`): the profiles that keep a domain name pointed at the
  router's address, each with its service, domain name, account, whether a password is set
  and how the router's last update went. Add profile creates one: kcc sends its options one
  at a time, reads each back, sets the service last (a profile without a service is not
  updated) and removes the profile again if a change fails, telling you what is left. Edit
  sends only the options you changed; the password is write-only (leave both fields empty to
  keep it); Remove asks for the profile's name. An account, a domain name and an update URL
  are compared as typed, so a change of letter case is a change and is sent. The dialog sets
  an interval in whole days, hours and minutes: an interval you leave as the dialog shows it
  is not sent again, so seconds the router keeps stay. The service list is what the router
  offers and kcc's command catalog knows; a profile whose service the router offers and the
  catalog lacks (`dynu`, `regru`, `rucenter`) shows that service as its chosen option and
  keeps it when you edit anything else; only "No service: stop updating" clears a service,
  and a service the catalog lacks cannot be chosen. An update URL is stored as typed, so do
  not put a password or token in it. A change to a profile whose domain is the name kcc reaches the
  router by asks first and can run inside the fail-safe timer you ask for. `kcc dyndns` does
  the same; MCP `kcc_dyndns_read` and `kcc_dyndns_write` ask for confirmation and arm no
  timer.
- **Packet capture** (`/system/capture`): the router's capture rules with how each capture
  stands. Set a rule gives an interface (spelled as the router lists it, such as `Bridge0`) a
  direction, a buffer, a largest size or a duration (the capture's bounds), the largest frame
  and a packet filter (the storage directory the router writes to is shown, not settable: the
  catalog cannot build its command). Only the fields you fill in are sent, each is read back
  with the lines beside it, and the rule never starts the capture. Start refuses a rule with
  neither a duration (at most an hour) nor a largest size, and a capture that already runs, and
  is read back from the router's status of that interface. Stop and reset stops the capture and
  drops the rule and the data of that interface. The router's catalog classes all of it
  destructive (a capture writes to the router's storage): it needs the destructive and the
  diagnostics permission and the router name typed. Captured frames and counters are private and nothing is logged.
- **Cable test and self-test** (`/system/cable`): the router's Ethernet ports with the result
  of their last cable test, as the rows the router answered, and the router's self-test the same
  way. Test cable takes the port's link down for a moment: kcc cannot tell which port carries its
  own connection, so every test is a management change that asks first and runs inside the
  fail-safe timer; it needs the diagnostics permission.

  On the command line: `kcc monitor rules|status|set|start|reset|cable-test|cable-result|
  self-test`; MCP: the reads of `kcc_diagnostics_read` and `kcc_monitor_write`.
- **Log**: the router log, live, with search and download. With `[logs] enabled` the
  page follows the router's log collector, so viewers add no router requests; otherwise
  all viewers of a router share one reader that asks the router at most every 5 seconds
  and stops when the last viewer leaves. Each line reads `<time> <level> <process>:
  <message>`, built from the router's log records (a part the router doesn't give is left
  out).
- **Indicators and USB** (`/system/device`): what each LED shows, what each button press
  runs, the indicator power mode and the router's own USB settings (a USB setting is
  changed only by a name the router lists, between 0 and 1, and is a management change).
  These maps belong to this router's hardware: another model has other LEDs, buttons and
  handlers, and a migration holds them with the reason shown until you include them by
  number. A handler that restarts or resets the router (`Reboot` or `FactoryReset`, in any
  letter case) needs the destructive permission: on the Web and over MCP a role that holds
  Destructive without Write may bind it, while `kcc system button` opens its session with
  Write first and refuses that role. A name the router lists (a LED, a control, a button,
  a press or a handler) is accepted only in the spelling the router lists.
  `kcc system indicators|usb|led|led-power|button|usb-mode` and `kcc_system_write` do the
  same.
- **Diagnostics**: ping and traceroute as background jobs with live output and Stop; a
  running diagnostic asks the router for its progress every half second. Firmware 5.1
  continues such a command in the same session instead of handing out a process id; kcc
  follows that form and shows each output line as it arrives, and Stop signs that
  session out. Only the user who
  started a job, or an admin, can follow or stop it. Starting a diagnostic (here, with
  `kcc diagnostics ping|ping6|traceroute|arping|iperf3` or with `kcc_diagnostics_write`) needs
  the `Diagnostics` permission, which the built-in `operator` and `admin` hold and `viewer` does
  not; a custom role that held `Write` when kcc was upgraded was granted it once by the
  `roles.json` upgrade (schema 1 to 2), any other custom role must be given it on the Roles
  page, and a role without it gets no form. A start
  needs `Read` as well. A role holding `RawRci` can still start diagnostics through the raw
  console. An older kcc binary refuses the upgraded `roles.json` (schema 2); restore it from the
  `pre-migration-1-<time>/` copy to downgrade.
  Reading the log and a capture's results needs only `Read`.

### System > Entware

Entware is an optional package system that runs from a drive on the router. The page
(`/ui/r/<router>/system/entware`) starts with whether the router can run it: it cannot
without the router's USB and storage components, or when no Entware installer exists for
its architecture, and the page says which. It then lists the `opkg` and `ext` components,
the architecture, the settings (drive, startup script, time zone, chroot, DNS override)
and the drives. kcc has not yet run any of this on a real router (see
[BACKLOG.md](BACKLOG.md)).

**Drive preparation.** Entware needs a drive with an ext2, ext3 or ext4 filesystem. On
**Storage**, **Prepare for Entware** (the permission `Destructive`, then the router ID
typed) wipes a medium the router can initialize and creates a swap and an ext4 partition.
The router does it in the background (the command reference says KeeneticOS 5.01 and
later): reload the page after a
few minutes. `kcc storage initialize <media> --confirm-destructive <router-id>` waits for
the ext4 partition, at most 10 minutes. Ejecting or initializing the drive Entware runs
from asks a second time (`--entware-ok` on the command line; without it exit code 10).

**Guided setup.** Choose a drive (or, with the router's own warning that it is untested,
the internal storage) and Set up Entware. A MIPS router that reports only `mips` asks
which installer to use, `mipsel` or `mips`; kcc refuses the wrong choice. Setup needs
`Destructive`, no changes applied but not saved to startup and no running fail-safe timer. It runs as a job: it
installs the missing `opkg` and `ext` components (the router restarts), starts the
installer once, follows the installer's five steps in the router log and checks the drive
setting, in at most 15 minutes. The job never saves to the startup configuration: it ends by offering Save to startup. The
command line is `kcc entware setup --drive <label>:/ [--arch aarch64|mipsel|mips]
--confirm-destructive <router-id>` (`--drive` takes `<label>:/` or `<uuid>:/` from `kcc
entware status`, or `internal`; anything else is refused with exit code 4 before the
router is asked).

**Settings.** Chroot, time zone and DNS override need `Write`, the startup script and
Remove Entware need `Destructive`. While **chroot** is on, Entware's start scripts run
with `/opt` as their root and kcc refuses every SSH action that contacts the router.
**DNS override** frees the router's DNS port 53 for a DNS server inside Entware and can run under the fail-safe timer you ask for:
while it is on, every device at home resolves names only through that server, so nobody
can open websites if it does not run. The page also says when the router's DNS filter
uses the `opkg` engine, which stops with Entware. **Remove Entware** clears the drive
setting; the files stay on the drive. On the command line: `kcc entware set
chroot|dns-override on|off`, `set timezone auto|<name>`, `set initrc <path under /opt/>`
and `kcc entware remove` (`--yes` for dns-override, `--confirm-destructive <router-id>`
for initrc and remove).

**SSH access.** For packages and services kcc signs in to Entware's SSH server with a key
of its own. The section shows once Entware runs from a drive, and only to a role with
`Destructive` on the router (a direct request from any other role gets 403); every action in it asks for the router ID (`--confirm-destructive
<router-id>` on the command line, reads included). kcc's outbound policy must admit the
router's address for SSH (`[outbound] allowed_networks`). The enrolment has two steps:

1. **Check router identity** (`kcc entware ssh probe`). kcc connects to the SSH port
   (222 unless you set another; `kcc entware ssh enable --port <n>`), reads the router's
   ed25519 host key without signing in, and shows its `SHA256:` fingerprint and a ticket.
   Compare the fingerprint out of band before you go on: from a trusted computer in the
   router's local network run `ssh -p <port> root@<router>` and read the fingerprint it
   shows (then stop at the password prompt), or `ssh-keyscan -t ed25519 -p <port> <router>
   | ssh-keygen -lf -`, or read it on the router with `dropbearkey -y -f
   /opt/etc/dropbear/dropbear_ed25519_host_key` (or run `ssh-keygen -lf` on a copy of
   `dropbear_ed25519_host_key.pub` from the drive, if the file exists). The ticket is valid for 5 minutes, for one
   attempt, for you and this router and port.
2. **Enrol** (`kcc entware ssh bootstrap --ticket <t> --fingerprint <SHA256:...>`). Tick
   that you confirm the fingerprint and enter the Entware root password; on the command
   line the password comes from `--password-file`, else `KCC_PASSWORD`, else a hidden
   prompt, never from an argument. kcc uses it once to install its key in the router's
   `authorized_keys` and never stores it; from then on kcc signs in with the key only. A
   warning appears when the password is still Entware's default (`keenetic`): change it
   on the router.

The page shows the state: **Not enrolled**, **Pending** (kcc's key is not confirmed yet)
or **Active**, with the pinned fingerprint and who enrolled it. Enrolling an Active router
again, or pinning a changed host key (**Check the new host key**, `kcc entware ssh repin`),
first needs a box ticked (`--yes` on the command line): kcc saves a new key and marks the
enrolment Pending before it contacts the router, so a wrong password or an unreachable
router leaves it Pending and the package and service actions stop until a new check and
enrolment succeed. A host key that differs from the pinned one is refused before any
password is sent, with both fingerprints shown, and audited as
`entware.ssh.hostkey_mismatch`. A change of the router's address clears the pin: check and
enrol again. **Revoke kcc's key** removes kcc's line from the router and then the local
state; **Forget here** (`kcc entware ssh disable`) forgets the key and pin on this side
only, and the router keeps kcc's key line until someone removes it there. **SSH
management** off keeps the enrolment but stops all SSH actions. Deleting a router that
still authorizes kcc's key warns you to revoke it first. Enrolment is Web and CLI only:
MCP can never enrol.

**Packages and services.** Once Active, **Packages** lists installed and upgradable
packages and updates the package lists, installs, removes or upgrades one package.
**Services** lists the init scripts in `/opt/etc/init.d` (named like `S51dropbear`),
shows whether one runs or its log records (masked without `RevealSecrets`), and starts,
stops or restarts one. A package name is lowercase letters, digits and `+ . _ -`, at most
64 characters, and kcc acts only on packages and services the same session listed. Changes
run as jobs and are read back on the router; kcc holds one SSH session per router and
four in all, so a list that waits behind a running change says the router is busy (after
25 seconds), and a change may take up to 10 minutes. On the command line:
`kcc entware packages list|upgradable|update|install|remove|upgrade` (the last three take
a package name) and `kcc entware services list|status|start|stop|restart|log` (all but
`list` take a service name; `log` takes `--lines N`, 1 to 1000, default 50). Every operation
is audited as `entware.ssh.*` with the router, the actor and the outcome, never the
output. The same operations over MCP are the `entware-ssh` toolset
([MCP_TOOLS.md](MCP_TOOLS.md)); [SECURITY.md](SECURITY.md) describes the trust model.

## Configuration and backups

`/ui/r/<router>/config` shows whether the running configuration is saved ([When are changes
saved](#when-are-changes-saved)) and the fail-safe timer (Save to startup while the
timer is not armed, in every saved state, Commit or Roll back while it is; a Save sent while it is armed is
refused and audited `armed`), names a scheduled action whose change the router has not
saved, and lists the router's backups. You can
back up the startup configuration, upload a configuration file as a backup, download a
backup redacted (or in full with RevealSecrets, audited), compare two backups (secrets
redacted on both sides), delete one, and restore one. Restore offers the migration
wizard, or a raw restore onto the same model: kcc uploads the file, reboots the router,
reconnects and checks the router's checksum. A raw restore has no live progress, and a
backup that changes the management address ends with "the router did not answer".
Backups are pruned by `[backups] keep_last` and `max_age`.

`kcc backup diff <older> <newer>` compares the two configurations command by command, in
order, including changed secrets, and prints the removed and added commands with every
secret replaced by `<redacted>` (JSON: `removed` and `added`); a difference too large to
compare in order is refused with exit 4. `kcc preset delete <id>` is destructive and needs
`--confirm-destructive <id>`. With `--json`, an argument error is the usual
`{"error": {...}}` object on stderr with `"kind": "usage"` and exit code 2.

## Presets and settings copy

![Preset review](images/presets.png)

`/ui/presets` stores named presets: groups of settings captured from a router, a backup
or an uploaded file, encrypted at rest. Open a preset to see its redacted lines, reveal
them (RevealSecrets, audited), apply it to a router, or delete it. Copy settings
(`/ui/copy`) does the same without storing a preset. Both walk through source, target,
options (Merge or Mirror, WireGuard keys), review, inputs, apply
(the fail-safe timer only if you tick it), then "Keep on the router, not saved (a reboot undoes it)", "Save to startup" or "Roll back". Unsaved drafts of a new preset live in
memory for an hour and are lost on restart. [MIGRATION.md](MIGRATION.md) explains the
groups and rules.

## Migration wizard

![Migration wizard](images/migration.png)

`/ui/migrate` moves a whole configuration onto another router in nine steps: source
(router, backup or file), target, inventory and port, radio and interface mapping,
review of every line with its disposition (a hardware-bound line also says what the target
reported about its hardware, and one left out for it can be included), inputs (passwords,
reconnect address), preview with downloadable plan and report, apply with live progress
and Stop, results with Commit or Roll back, and the final report. [MIGRATION.md](MIGRATION.md) covers the
rules.

Runs of the migration wizard and of presets and copy settings are kept on the kcc host
under `<state>/migrations/`. Each user keeps at most 10 unfinished runs of each wizard (the
migration wizard, and presets with copy settings); an 11th start is refused with the
reason. A run whose last change is more than a day old counts as abandoned and no longer
as unfinished, and kcc deletes what it sealed for it (the source, the copied settings and
the typed passwords; a migration left that long must be started again). A run, finished
or abandoned, is deleted 30 days after its last change,
with everything kcc kept for it; the deletion happens when the wizard's page is next
opened. An apply that nobody finishes ends when the router's fail-safe timer runs out:
the run then shows that the router rolled the changes back.

## Advanced: command explorer and consoles

`/ui/r/<router>/explorer` searches the router's command catalog for its firmware and
model, shows each command's arguments and runs it with validated input. Background
commands that only read run as jobs; one that changes the router is refused, and its
detail page offers no Execute button. The RCI and CLI consoles send raw requests that are still
validated against the catalog; they need the RawRci permission. Writes go through the
change workflow. The RCI console's GET sends only a command the catalog classes as a read, a
`show`: for any other command (`components list`, `tools ping`, a setting such as
`system country`) the check and the send both answer that the command does not accept GET
requests and nothing is sent; change it with POST, which asks for the confirmation and takes
the backup. In the CLI console an administrator can tick "Send without catalog
validation" for a command the catalog does not know; such a line counts as destructive:
it needs the Destructive permission and the router ID typed in the dialog, and runs
under the recovery timer. Answers, the configuration lines of `show running-config` included,
show secrets as `********` unless you hold RevealSecrets on that router. On the CLI,
`kcc show` and `kcc rci` print them as `<redacted>` under the same rule.

### Read the router's settings

A raw read never changes anything, so `kcc rci get`, the MCP tool `kcc_rci_read` and a GET in the
RCI console refuse every command the catalog classes above a read, a setting included: a setting
is read in one of these ways.

- `kcc show running-config` prints the whole running configuration as text, and any Read-class
  `show ...` command answers (`kcc rci get show version`).
- The typed reads and pages of each area (interfaces, Wi-Fi, DHCP, routing, VPN, ...).
- `kcc rci get show rc <path>` (running) and `kcc rci get show sc <path>` (startup) read one
  subtree of the configuration as a tree, for example `show rc ip http` or `show sc system`.
  The words after `show rc` must be a configuration path of the catalog for the router's
  firmware and model, never an action (`tools ping`, `erase`, `system reboot`) or a `no` form,
  and a bare `show rc` is refused: name the part you want, or use `show running-config` for the
  whole. An instance goes in the data: `--data '{"name": "Wireguard0"}'` for an interface. The
  same words work in `kcc rci post --data '{"show":{"rc":{"ip":{"http":{}}}}}'`, in MCP
  (`path: ["show","rc","ip","http"]`) and in the RCI console. The request is a read and needs only
  Read on the router (and RawRci on the command line and in the console); mixed in one body with a
  change, the change's class applies. A name only the router lists and the manuals do not
  document is read only beside the manuals' settings, in a namespace where the manuals type no
  command as an action (`ipv6 access-list`, `dns-proxy route`); the others are refused
  (`easyconfig pppoe start`, `components list-sandboxes`, `ussd`). A body holds at most 16
  nested levels and 4,096 members, each key is one command word, and only the first 20 problems
  of a refused body are listed; the body of every other raw request has the same limits. A
  problem shows a longer member name cut to 64 characters. The answer is masked like every
  other, and a result over the MCP size cap is cut and says so: ask for a narrower path.
- `kcc backup get` reads the saved configuration, redacted.

The CLI console completes the line you type, and the RCI console its Command path field (the
words of the path are the line), with the router's own command completion: the commands that
may come next with a one-line description, and the syntax hint where a value is typed. Tab completes the shared start (or the only match), the arrow keys choose, Enter takes
the choice into the line without running it, and Esc closes the list. It needs only the Read
permission and runs nothing. kcc sends the router command words only: a word goes out once the
router has listed it as a keyword, so a password or key you type, and the word you are still
typing, are never sent for completion, logged or audited. When the router does not answer, the
offline catalog answers, marked as such, with keywords and, on KeeneticOS 5.1, the router's
one-line descriptions that kcc carries (`kcc catalog search` shows them too). The list shows at
most 200 completions and says when there are more: keep typing to narrow it. The router's text
is redacted like every router answer unless you hold RevealSecrets on that router. `kcc rci complete
"show i"` (`--json` for fields) and the MCP tool `kcc_rci_help` give the same answer.

## Administration

![Audit log](images/audit.png)

`/ui/admin` holds:

- **Users**: create accounts, change roles, disable, unlock, delete. The last enabled
  admin can't be removed, and nobody can act on their own account here. On the command line
  `kcc user delete <name>` deletes an account under the same rules, confirmed with
  `--confirm-destructive <name>` or the name typed back.
- **Roles**: custom roles with permissions and router-name globs (for example `lab-*`).
  You can grant only roles whose permissions and routers you hold yourself (the CLI's
  `kcc user add` and `kcc apikey create` apply the same rule to the `[cli] role`). The
  permissions ManageNotifications and ManageSchedules open the two pages below; the
  built-in `admin` holds them, `operator` and `viewer` do not, and a custom role gets
  them with their checkboxes.
- **API keys**: create keys for MCP clients (shown once) and revoke them. The "Last
  used" column shows the last MCP tool call with the key, recorded at most once a minute.
  A key name is 1 to 64 lowercase letters, digits, dots, hyphens or underscores. "Expires
  in" (never, 7 days, 30 days, 90 days or 1 year) gives a key an expiry; from then on MCP
  requests with it get HTTP 401, and the "Expires" column flags it as expired until you
  revoke it. `kcc apikey create <name> --role <role> --expires-in <duration>` does the
  same from the command line with any duration from one second to ten years (`12h`,
  `30d`, `1y`); without `--expires-in` a key never expires. `kcc apikey list` shows the
  expiry as Unix seconds and marks expired keys (`--json`: `expires_at`, `expired`).
- **Notifications**: Telegram notifications (ManageNotifications), described below. The
  tab shows only to roles that hold the permission.
- **Scheduled actions**: weekly scheduled actions (ManageSchedules), described below. The
  tab shows only to roles that hold the permission.
- **Audit log**: search, filter and export the hash-chained audit log (ViewAudit). A role
  scoped to some routers sees only those routers' entries; entries that name no router
  (sign-ins, account changes) are shown only to a role scoped to all routers.
- **MCP**: the MCP settings (ManageMcp), described below. The tab shows only to roles
  that hold the permission.
- **Server**: the running configuration summary and catalog versions, with a link to the
  MCP settings.

Your own account page (`/ui/account`) changes your password and language; a password
change signs your other sessions out and keeps the one you made it in. After
`kcc admin init`, or an administrative reset, the first sign-in must change the
password.

Changes made with the CLI (`kcc apikey revoke`, `kcc user disable`, `kcc user passwd`)
reach a running `kcc serve` within about 2 seconds: a revoked key is refused, and the
account's signed-in sessions end when it is disabled or its password is reset; their open
live views end within 5 seconds after that.

### Administration > MCP

`/ui/admin/mcp` changes the `[mcp]` settings while `kcc serve` runs, one section at a
time: **Tools** (toolsets, read-only, destructive tools, result size, local stdio and
its role), **Endpoints** (MCP over HTTP, which listener serves `/mcp`, the dedicated
listener's address, port, public URL and certificate; for a self-signed certificate the
SHA-256 fingerprint and a PEM download), **Sign-in** per listener (API keys are always
on; OAuth and client certificates; `required` only on the dedicated listener),
**kcc sign-in** (token lifetimes and the issuer, or why there is none), **Identity
provider** (issuer, audience, JWKS URL, role claim, claim value and scope to role rows,
signing algorithms, CA bundle upload) and **Client certificates** (CA upload and the role
of a certificate). Under each value the page says where it comes from: an environment
variable or `[mcp] locked` makes it read-only; "Overridden on the Web" offers a reset to
kcc.toml.

A change that reduces safety (destructive tools on, read-only off, turning on a toolset
marked "Reduces safety" (`raw`, `entware-ssh`), stdio on or a stronger stdio role, an
OAuth sign-in method, adding client certificates or dropping `required`, any identity
provider setting, the role of a client certificate, longer token lifetimes, plain HTTP on
the dedicated listener, a non-loopback dedicated listener) asks for your password first;
resetting the toolsets back to kcc.toml never asks. A wrong password counts toward the
sign-in lockout, and a lockout leaves your current session signed in. A role you name must be one whose permissions and routers you hold.
The same holds for the roles a sign-in source hands out: changing the identity provider's
issuer, audience, JWKS URL or role claim, switching a listener to it, or uploading its CA
bundle needs a role that covers every role its mappings name (even mappings from
kcc.toml), and switching a listener to client certificates or uploading the client CA
needs a role that covers `[mcp.auth.mtls] default_role` (`viewer` when unset). The page
refuses the change, before asking for the password, and names the role.
Tool settings apply at once (open MCP sessions get a tightening at their next call, new
sessions get a loosening). Listener and sign-in changes restart the listener they affect:
the page shows "Restarting" and then the outcome; if the new listener cannot start, the
previous one serves again, the settings file stays as it was and the page says why. A
restart of the main listener interrupts the Web UI for at most `server.shutdown_timeout`
plus 10 seconds. Sign-in with another identity provider (`external`) needs the issuer,
audience and JWKS URL of **Identity provider** (see "Use your identity provider" below);
without them, or with a JWKS host on a private address kcc.toml does not admit, the restart
reverts with the reason. kcc sign-in needs an issuer; without
one (no DNS name in `web.public_url` and a non-loopback main listener, or the Web UI off)
the page refuses it and says why. CA files are uploaded as PEM files of at most 64 KiB
holding one to ten CA certificates; nothing on the page takes a file path. Replacing the
client CA while a listener uses client certificates, or the identity provider's CA bundle
while a listener signs in with the provider, asks for your password and restarts those
listeners; if they cannot start with the new file, the previous file is put back.

### Connect an MCP client with your kcc account

When an administrator sets **Sign-in > OAuth** of a listener to **kcc** on
Administration > MCP, MCP clients sign in with a kcc account instead of an API key. Add the
server with exactly the URL the MCP page shows for that listener (for example
`http://localhost:8443/mcp`). The loopback spellings of the same port (`127.0.0.1`,
`localhost`, `[::1]`) and the listener's public URL are accepted too; any other address is
refused as an unknown resource:

```text
claude mcp add --transport http kcc http://localhost:8443/mcp
```

The client registers itself, then opens your browser on kcc's sign-in page. Sign in with
your kcc account; the consent page then shows the name the client gave (marked
**unverified**: any program can choose any name), the host the browser returns to, your
account and your role. **Allow** only when you started this connection. The client then
calls MCP with your account's current role: a role change, a disabled account, a password
change or a revoked connection applies to its next call. An account that must change its
password is sent to the account page first and cannot connect clients until it has.

With kcc's own or another private CA on an `https` listener, Node-based clients such as
Claude Code need the CA: `NODE_EXTRA_CA_CERTS=/path/to/ca.pem claude`. Native clients
(Claude Code, Codex, Cursor, VS Code) sign in this way; browser-based clients, such as the
MCP Inspector's web UI, are refused at `/oauth/token` by the server's Origin check.

### Connections and clients

Administration > MCP has a second tab, **Connections** (`/ui/admin/mcp/connections`,
permission ManageMcp). It lists the MCP clients signed in with a kcc account by account:
the client's name (unverified), the host the browser returns to, when it connected, when it
last got a token and the MCP server it is for. **Revoke** ends one connection, **Revoke
all** every connection of an account (type the account name to confirm); the client's very
next MCP call is refused and its tokens can no longer be refreshed. The account and its
role are not changed here, and no token is ever shown.

**Registered clients** lists every client with its redirect URIs, who registered it and
its connections, and how many of the 50 places are taken. **Delete** removes a client and
revokes its connections. **Register a client** is for an MCP client that cannot register
itself: a name and one to five redirect URIs (http to `127.0.0.1`, `[::1]` or `localhost`,
https, or an app scheme such as `com.example.app:/callback`), under the same rules and the
same limit as clients that register themselves; a client registered here is never removed
for being unused.

The same from the command line, with the `[cli] role` holding ManageMcp:

```text
kcc mcp settings show
kcc mcp connections list
kcc mcp connections revoke <grant-id> --confirm-destructive <grant-id>
kcc mcp connections revoke-account <user> --confirm-destructive <user>
kcc mcp clients list
kcc mcp clients delete <client-id> --confirm-destructive <client-id>
```

`kcc mcp settings show` prints every `[mcp]` value the MCP page manages with where it comes
from (environment, kcc.toml locked, Web, kcc.toml, default); `--json` prints one document.
A revocation or deletion needs `--confirm-destructive` naming what goes, or that name typed
on a terminal; `--yes` does not stand in for it. Exit codes: 10 without ManageMcp or the
confirmation, 4 for a malformed id, 2 when there is nothing to revoke or delete. A running
`kcc serve` applies them at the client's next MCP call.
### Use your identity provider

A listener whose **Sign-in > OAuth** is **External identity provider** accepts access
tokens of your own OpenID Connect provider (Keycloak, Authentik and similar) besides API
keys. kcc is only the resource server: the provider registers the MCP clients, signs the
users in and asks for their consent, and kcc checks each token and maps it to a kcc role.
The protected-resource metadata of the listener names the provider as the authorization
server, so MCP clients go there to sign in.

A Keycloak example (realm `home`, kcc reachable as `https://kcc.example.net`):

1. **Client registration.** Under Realm settings > Client registration, allow the MCP
   clients to register themselves (anonymous dynamic client registration, limited by the
   trusted-hosts policy to the hosts your clients run on), or create a public client with
   the client's redirect URI by hand.
2. **Audience.** Add a client scope with an **Audience** mapper whose included custom
   audience is `kcc-mcp`, and make it a default scope of the MCP clients. Every token kcc
   accepts must name this audience.
3. **Groups.** Add a **Group Membership** mapper (claim name `groups`, full group path
   off) to the same scope, and put the users in groups such as `kcc-admins`.
4. **Signing key.** kcc accepts the algorithms you list; an `ES256` (or `EdDSA`) realm key
   is a good choice.

On Administration > MCP, **Identity provider**:

- **Issuer**: `https://keycloak.example.net/realms/home` (exactly as the provider writes
  it into `iss`; a bare host gains a trailing `/`);
- **Audience**: `kcc-mcp`;
- **JWKS URL**: `https://keycloak.example.net/realms/home/protocol/openid-connect/certs`;
- **Role claim**: `groups`, with the rows `kcc-admins` -> `operator` and so on (or leave
  the role claim empty and map scopes to roles);
- **Signing algorithms**: `ES256`;
- **CA bundle**: upload the provider's CA when its certificate is not from a public CA.

Then set **Sign-in > OAuth** of the listener to **External identity provider**. A mapped
role must be one whose permissions and routers you hold, and so must every role already
mapped when you change the provider, switch a listener to it or upload its CA bundle; a
token without a mapped group or
scope, for another audience or issuer, expired, without a subject, or signed with another
algorithm or key is refused. A provider on a private, loopback or link-local address is
refused unless `[mcp.auth.oidc] ssrf_allow_hosts` or `ssrf_allow_cidrs` in kcc.toml admit
it (the Web cannot set them). The audit log names such a caller `oidc:<preferred_username>`
(or its subject), with characters other than letters, digits and `-._@` written as `%XX`.

### Client certificates

An MCP listener with TLS can admit clients by a TLS client certificate instead of a key or
a sign-in. kcc does not issue certificates: bring a CA you run (or an existing one) and
the certificates it signs.

1. Make sure the listener has TLS: the `[server]` certificate for the main listener, or
   the dedicated listener's `tls` (`main` or `self_signed`; plain `none` cannot ask for
   certificates).
2. On Administration > MCP, **Client certificates**, upload the CA as a PEM file (at most
   64 KiB, one to ten CA certificates, nothing else). The page lists the stored
   certificates' subjects. Choose the **Role of a client certificate** (`[mcp.auth.mtls]
   default_role`, `viewer` when unset): it must be a role whose permissions and routers you
   hold.
3. Under **Sign-in**, set **Main listener client certificates** or **Dedicated listener
   client certificates** to **Optional** (a certificate signs in, other clients still use
   an API key or OAuth) or, on the dedicated listener only, **Required** (the TLS handshake refuses a client without a
   certificate from this CA, API key holders included). The listener restarts and kcc
   checks that it enforces the rule; if it does not, the previous settings serve again.
4. Point the MCP client at the listener's `/mcp` URL with its certificate and key.

kcc names the caller after the certificate's first common name (else its first DNS name;
the name may hold only letters, digits and `-._@`, else the certificate signs nobody in)
and audits it as `mtls:<name>`. A client
that sends both a certificate and a key is treated as the certificate. Revocation uses the
CRLs the CA and the certificate name; a certificate whose CRLs cannot be fetched is
refused, and one with no CRL distribution point under a CA without one is never checked.
Replacing the CA while a listener uses client certificates asks for your password and
restarts those listeners. Desktop MCP clients rarely support client certificates. On the
main listener, which also serves this Web UI, **Optional** can make a browser that holds
a certificate from this CA show a certificate picker, and a browser that offers a
certificate from another CA is refused at the handshake, the sign-in page included.

### Administration > Notifications

`/ui/admin/notifications` sets up the Telegram bot kcc sends notifications through.

- **Status**: whether the notifier runs in this kcc process (without it, changes apply
  at the next start), how many messages wait or were dropped, whether a bot token is set
  and since when, and the Bot API address. The address comes from
  `[notify.telegram] api_url` in `kcc.toml` and cannot be changed on the page. When
  Telegram refuses the token, a banner says so and nothing is sent until a new token is
  saved.
- **Bot token**: paste the token BotFather gave you and save it. kcc seals it with its
  master key and never shows it again; the page only says that a token is set. **Remove
  token** asks first, then deletes it.
- **Settings**: turn sending on or off, pick the message language (or the server's
  default), choose whether messages name clients by name and MAC address instead of a
  pseudonym (client IP addresses are never sent), and tick the events to send.
- **Chats**: add a chat by its numeric id or public `@username`, with a label, an
  optional forum topic id and a "send without sound" switch; up to 10 chats. A chat
  Telegram refused shows why; remove it and add it again once the bot is back in it.
- **Test message**: sends one message to the chosen chat and shows whether it was sent
  or why not.

Every change is audited (`web.notify_settings`, `web.notify_token`,
`web.notify_chat_add`, `web.notify_chat_remove`, `web.notify_test`); the entries name a
chat by its label and never carry the token or a chat id.

The settings and chats are kept in `notify.json` in the state directory, the delivery
state (when the token was set or refused, chats Telegram refused, the firmware version
already announced per router) in `notify_state.json`, and the token itself sealed in
`notify/telegram.token.sealed`. Messages report what the `kcc serve` process itself sees:
a change or audit entry made by the CLI or `kcc mcp stdio` is not announced.

`kcc notify` does the same without the Web UI, under the same permission (the `[cli] role`
needs ManageNotifications) and with the same checks:

- `kcc notify show` prints the settings, whether a token is set and since when, whether
  Telegram refused it, and the chats with any that Telegram disabled (`--json` for a
  document; it never contains the token).
- `kcc notify enable|disable`, `kcc notify events <list|default>` (a comma-separated list
  such as `router_down_up,job_failed`), `kcc notify locale <tag|default>` and
  `kcc notify client-details on|off` change the settings.
- `kcc notify token` reads the token from `--file <path>` (readable by its owner only),
  `--password-file`, `KCC_PASSWORD` or a hidden prompt, never from an argument;
  `kcc notify token --clear` removes it.
- `kcc notify chat add <id> --label <text> [--thread <n>] [--silent]` and
  `kcc notify chat remove <id>` edit the chats.
- `kcc notify test [--chat <id>]` sends one test message from the command itself (to the
  first chat unless `--chat` is given), with the `[notify.telegram]` settings of its
  `kcc.toml`. On failure it exits with code 6 and names the class (`no_token`,
  `token_rejected`, `chat_refused`, `rate_limited`, `unreachable`, `rejected`); a refused
  token or chat is recorded as the running notifier records it.

```bash kcc-doc-test
kcc notify chat add -1001234567890 --label Family --silent
kcc notify events router_down_up,change_failed,job_failed
kcc notify show
```

The audit actions are `cli.notify_settings`, `cli.notify_token`, `cli.notify_chat_add`,
`cli.notify_chat_remove` and `cli.notify_test`, with the parameters of their Web
counterparts. A running `kcc serve` picks the changes up within about 2 seconds.

### Scheduled actions from the command line

`kcc scheduled` manages the weekly scheduled actions without the Web UI. Every command
needs ManageSchedules for the `[cli] role`; a schedule also needs the permissions of its
action on its router (policy switch and backup `Write`, reboot `Destructive`, preset
`Read`, `Migrate`, `Write` and `Save`, plus `Read` and `Migrate` on the preset's source
router). Scheduled changes are applied on the router and never saved to the startup configuration: a reboot undoes them.

- `kcc scheduled list` and `kcc scheduled show <id>` print the schedules the role sees,
  with the next run in the schedule's time zone; `show` adds the last runs (`--json` for
  a document).
- `kcc scheduled add --router <id> --name <text> --days mon,tue,... --at HH:MM
  [--tz <zone>]` with exactly one action: `--policy-switch --mac <mac> --policy <name>`,
  `--preset <id> [--ack-documentation-tier]`, `--backup` or `--reboot`. The zone
  defaults to `[schedules] default_timezone`. Before anything is stored, kcc checks the
  router as the Web page does: the client must be registered and the policy must exist;
  a preset must plan without input, management or WireGuard private-key lines. A policy
  switch or preset needs `--yes` (or a "yes" on the terminal), a reboot
  `--confirm-destructive <router-id>`.
- `kcc scheduled edit <id>` takes the same options (each optional; `--router` moves the
  schedule) and runs the same check and confirmation.
- `kcc scheduled pause <id>`, `kcc scheduled resume <id>` (checked again) and
  `kcc scheduled delete <id>`. Adding, editing and resuming make the CLI user
  (`cli:<user>`) the owner whose authority later runs use.
- `kcc scheduled run-now <id>` runs the schedule once in this process, as its owner,
  with the same confirmation; the run is recorded without a slot and audited as
  `schedule.run` requested by `cli:<user>`. It sends no Telegram message (a running
  `kcc serve` shows the run in its ledger), and a busy router ends it at once with exit
  code 5 instead of being tried again. The CLI never starts the scheduler: slots run only
  in `kcc serve`.

A refused check or a run that did not succeed prints the reason and exits with a code
that follows it: 10 for `forbidden`, `firmware` and `documentation_tier`; 5 for
`router_busy`; 4 for `client_unknown`, `policy_unknown`, `preset_unavailable`,
`not_ready`, `management_lines` and `wireguard_key`; 6 for the rest, including a router
that could not be read.

```bash kcc-doc-test
kcc router add home --url "$ROUTER_URL" --login admin --password-file router.pw
kcc scheduled add --router home --name "Nightly backup" --days mon,thu --at 03:30 --backup
kcc scheduled list
```

The audit actions are `cli.schedule_add`, `cli.schedule_edit`, `cli.schedule_pause`,
`cli.schedule_resume` and `cli.schedule_delete`, with the parameters `id`, `action`
(the action kind) and `router`; never a client or a policy. A running `kcc serve` picks
the changes up within about 2 seconds.

### Administration > Scheduled actions

`/ui/admin/scheduled` lists the weekly scheduled actions on the routers your role covers:
name, router, days, time and time zone, what the action does, its owner, whether it is
active or paused (and why), the next run in the schedule's time zone and the last run's
result. A schedule does one of four things: put a registered client under an existing
connection policy, apply a stored preset (Merge only), back up the startup configuration,
or restart the router. Scheduled changes are applied on the router and never saved to the startup configuration: a reboot undoes them.

- **Add scheduled action** opens a dialog: a name (unique on the router), the router, the
  days, the hour and minute, and an IANA time zone (suggested from kcc's own time zone
  data, starting with `[schedules] default_timezone`). For a policy switch it lists the
  router's registered clients and its policies; when kcc cannot read the router it says
  so and the other actions stay available. For a preset it lists the presets you may
  apply and, for a router whose firmware line is only documentation-based (or unknown),
  asks you to acknowledge that. A restart needs the router's ID typed.
- kcc checks the schedule with the running scheduler before storing it (your permissions,
  the client and the policy on the router, or the preset's eligibility); a refusal is
  shown in the dialog. You need ManageSchedules plus the action's permissions on the
  router: Write for a policy switch or a backup, Destructive for a restart, and Read,
  Migrate, Write and Save for a preset (plus Read and Migrate on the preset's source
  router). Each router holds at most 64 schedules, 256 in total.
- **Edit** and **Resume** make you the schedule's owner; every run uses its owner's
  permissions at that time. **Pause** stops the slots until a resume; **Delete** asks
  first and removes the schedule with its run history.
- **Run now** asks first (a restart needs the router's ID typed) and starts the run in
  the background with your permissions checked besides the owner's; its result shows
  under "Last run" and in the Telegram message. A run-now is never retried: on a router
  busy with another change it ends skipped (`router_busy`).

The schedules are kept in `schedules.json` in the state directory; every run is recorded in
`schedule_runs.json` (the last 20 per schedule) before it starts, which is what keeps a slot
from running twice. A slot that is more than 2 minutes late is skipped and reported, and
a router busy with another change is tried again every minute for 10 minutes.

Schedules run only in `kcc serve`. Without it the page says so, and only lists, pauses
and deletes them. Every change is audited (`web.schedule_create`, `web.schedule_update`,
`web.schedule_pause`, `web.schedule_resume`, `web.schedule_delete`,
`web.schedule_run_now`) with the schedule id, the action kind and the router only; a
refusal is audited with its code.

A router's dashboard names its next scheduled action ("Next scheduled action: <name>,
<time>"). While a scheduled policy switch or preset left changes the router has not saved,
the router's configuration page says "Change applied by scheduled action <name> at
<time>, not saved to the startup configuration: a reboot undoes it", as long as the router's configuration checksum is
the one the run recorded.

## Metrics

The Web UI doesn't chart Prometheus metrics. Enable `[metrics]` and use the Grafana
dashboard in `deploy/monitoring/`; see [MONITORING.md](MONITORING.md).

## Language and theme

The masthead's language menu offers English, Russian, Ukrainian, German, Belarusian and
Kazakh; the theme menu offers light, dark and system. Both are stored in cookies set by
the page's JavaScript, so without JavaScript they do nothing. When you're signed in, the
language menu also saves the language to your account, as the account page does, and
every next page uses it. The sign-in page follows the cookie and shows only these two
menus. See [I18N.md](I18N.md).
