# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **Dependency updates.** The MCP library `rmcp` moves from 3.11.0 to 3.15.0, which writes the
  arguments and answers of a call to the log at trace only, no longer at debug; kcc masks them as
  before. Also hyper 1.13.0, ipnet 2.12.3, clap 4.6.10 and toml 1.2.3.

### Added

- **Command descriptions without a router's answer.** `kcc catalog search` and the offline
  completion of the consoles show Keenetic's own one-line description of each command on
  KeeneticOS 5.1 (none yet for other lines), stored apart from the command catalog's structure
  and cut to 12 words. `kcc-capture --complete` now keeps the descriptions in the tree it writes.
- **Schedule action days are the router's list.** `kcc schedules action` and `remove-action` take
  `--days 1,2,3,4,5` (0 is Sunday, `*` every day) and `kcc_schedules_write` takes `days` beside
  `at: [minute, hour]`, instead of the former bit field, which the CLI manual does not describe and
  which could not name an action the router already had. The Web dialog sends the list too.
- **More of what kcc adds can be removed.** A custom DNS filter profile (`no dns-proxy filter
  profile <name>`: Web filtering tab, `kcc dns remove-filter-profile`, `kcc_dns_write` with
  `filter_profile`, a `name` and `remove: true`; refused while a client or an interface is assigned it);
  one action of a schedule on the Web (the Schedules page now lists the configured actions, each with
  its own Remove); one allowed address of a
  WireGuard peer on the command line (`kcc vpn remove-wireguard-allowed-ip`) and over MCP
  (`wireguard_allowed_ip` with `remove: true`), refused unless the peer holds it; a mesh member
  (`no mws member <id>`, which the manual says leaves the member pending a factory reset: Web mesh
  page, `kcc mesh remove-member`, `member_remove` of `kcc_mesh_write`; destructive, confirmed, and the
  router must list the id); a kcc account on the command line (`kcc user delete <name>`, confirmed with
  `--confirm-destructive <name>`; your own account, the last administrator and a stronger role are
  refused); and a stored backup over MCP (`kcc_backup_delete`, destructive and confirmed). None of the
  router removals has been run on a real router.
- **Connection limits and lockout counters on the Security page.** The page shows the state of the
  router's protection against connection floods (on or off, blocking now, the connections from
  outside, from the home network and in total, the table size) with a link to the general page that
  changes its settings, and for each lockout policy the sources blocked now, blocked per hour,
  tracked now and blocked in total. `kcc system options` and the `conntrack` operation of
  `kcc_system_read` now report the connection counts too.
- **Brute-force lockout policies and the router's configuration backup.** The Security page
  (`/system/security`) shows, for the web interface, SSH, Telnet, FTP and the VPN server, the policy (failed
  sign-ins, lockout minutes, observation minutes) and, on KeeneticOS 5.2, how many sources are blocked now;
  `kcc system lockouts|lockout <service> --threshold N --duration N --window N [--reset]` and the `lockout`
  operations of `kcc_system_write` and `kcc_system_read` do the same. The ranges are the CLI manual's, per
  service and refused before anything is sent (the manual of the 5.1 line; 5.2 is assumed to agree): web interface,
  SSH and Telnet 4 to 20 failed sign-ins, FTP 3 to 20, VPN server 2 to 20; a lockout of 1 to 60 minutes (VPN server
  1 to 120); an observation window of 1 to 10 minutes (VPN server 1 to 20); the router's default is 5, 15, 3.
  Reset sends `lockout-policy 0`, which the manual defines as the return to that default; the `no` form, which the
  manual says disables brute-force detection, is never sent and no surface offers it. A policy decides who may
  keep trying to sign in, so every change of it, a reset included, is a management change: it asks first and
  runs under the recovery timer. On KeeneticOS 5.2 the same page and `kcc system backup-status|backup-password|backup-image|
  backup-discard|backup-commit` (and the `backup_*` operations of `kcc_system_write`) show whether a backup
  password is set, set it (only while none is: clear it first to replace it) and clear it, write the encrypted
  backup image to a new file on user storage (it needs the password and `Write`; the file holds the whole
  device configuration), and discard or apply a restored backup (destructive: applying it restarts the router
  and needs the router name typed). The password is a secret: it is never shown, logged, audited or returned,
  and the router reports only whether one is set. Restoring an image is not offered. A migration does not carry
  the backup password or state. The Telnet lockout-policy synopsis of every catalog line is corrected (the
  manual misspells its context marker `cconfig-telnet`, so the CLI line could not be bound).
- **Keyword filter (`ip hotspot filter`, KeeneticOS 5.2).** The Network > Keyword filter page
  (`/filter/keywords`, next to the application filter) lists the profiles (one keyword group, a
  schedule and a switch each), who they are assigned to and the keyword groups the router lists, and
  creates, changes (description, group, schedule, on or off), removes and assigns them to a client or a
  segment: `kcc hotspot filter show|add|edit|remove|assign ...`, and the operations `keyword_profile_add`,
  `keyword_profile_edit`, `keyword_profile_remove`, `keyword_assign_host` and `keyword_assign_interface`
  of `kcc_ntce_write` (read with `keyword_filter` of `kcc_ntce_read`), so no tool is added. A profile is
  built and read back, then switched on as a second change; a failure removes it again only while the
  router lists it holding what the addition set, and the page, the command line and MCP say what is
  left. A router without the Domain keyword filtering component (`keyword-filter`) shows a notice and
  every change is refused before a request. Groups are named exactly as the router lists them; a profile
  that a client or a segment uses is not removed; assigning to a segment is a management change. The
  application filter's machinery (line read-back with the rows beside it, the segment risk, the
  assignment commands) is shared; the commands and the profile (no kind and no rules of its own) are not.
  The migration holds the whole group until the target has the component, holds a client's assignment
  for an unknown client, and sends a profile whole or not at all. The shapes of `show rc ip hotspot
  filter` and of the keyword groups are assumed from the catalog (the capture router has no such
  component); their effect on a real router is not verified.
- **VRRP tracking objects and routes by domain list in connection policies (KeeneticOS 5.2).** The Routing
  page's connection policies tab lists a policy's routes by domain list (`ip policy <name> dns-proxy route
  object-group <list> ...`) and adds or removes one (the list, an interface and/or gateway, `auto`,
  `reject`), and a VRRP tracking panel lists the tracking objects (`track ip-routing`, `track
  list-boolean`) with their state and the VRRP groups they are attached to, adds and removes objects,
  and attaches an object to a group with a decrement or takes it off (`kcc policies dns-routes|dns-route`,
  `kcc routes tracking list|ip-routing|list-boolean|attach|detach`; the operations `dns_route` of
  `kcc_policies_write`, `track_ip_routing`, `track_list_boolean` and `vrrp_track` of
  `kcc_routing_write`, and the reads `dns_routes` of `kcc_policies_read` and `tracking` of
  `kcc_routing_read`). Every name must be listed by the router with its exact spelling before
  anything is sent, and each change is read back from the running configuration, with the other
  routes, objects and attachments checked to be unchanged. The attachment, its removal and the removal
  of an attached object are management changes: confirmed and run under the router's recovery timer,
  since a tracked object that goes down lowers a group's priority and can move the group's address to
  another router. The shapes of a populated `show rc track` and of an interface's `vrrp` member, and of
  a policy's `dns-proxy` member, are assumed (the router they were captured from keeps none). The
  migration copies these lines and renames the interface they name; an object that watches an
  interface the target does not list is held together with the VRRP attachments naming it (the
  operator can include them), and an object id the target keeps with another kind is a conflict.
  Ids and names are at most 64 characters on every surface, a VRRP group row with a member kcc does
  not know is refused instead of read as having no attachment, and a policy's `dns-proxy route rule`
  member is left as it is.
- **KeeneticOS 5.2: xDSL line statistics and the WireGuard server's listen port and client routing.**
  `kcc interfaces dsl-stats <name>`, the `dsl_stats` read of `kcc_interfaces_read` and the interface
  drawer of the Web UI show the forward-error-correction, CRC, HEC, errored-seconds, severely-errored-seconds
  and unavailable-seconds counters of a DSL interface, downstream and upstream. The read is asked for a listed
  DSL interface only; a router or firmware without it answers "not available" and nothing else breaks.
  On the VPN servers page, `kcc vpn-server wireguard-listen-port|wireguard-peer-routing` and the operations
  `wireguard_listen_port` and `wireguard_peer_routing` of `kcc_vpn_servers_write`, a WireGuard server's UDP
  listen port and each client peer's routing (all traffic, or local and custom networks only) are read and
  changed. A listen port change is a management change (confirmation and the recovery timer), since the
  remote clients, kcc among them, reach the router on it; that holds on every path that writes the port
  of a bound server (also `kcc vpn wireguard-listen-port` and `kcc_vpn_clients_write`). The server and the
  peer must be listed in the router's own spelling first, the mode and the port are read back with the
  other servers' ports and the routing of (up to 32 of) the other peers, and a change to what the server
  already has, or a port another server has, is refused. The routing mode has no command of
  its own in the catalog: kcc derives it from the IPv4 default range among the peer's allowed ranges
  (assumed, not captured; split halves such as `0.0.0.0/1` and `128.0.0.0/1` do not count) and writes only that range; IPv6 ranges are never written. Public keys read whole;
  no private or preshared key is read.
- **Incoming call filter of a SIP line (KeeneticOS 5.2.2).** The Phone lines page shows, for each SIP
  line, the numbers it blocks and the numbers it admits (the options `blacklist` and `whitelist`, with
  their switches `enable-blacklist`, `enable-whitelist` and `enable-whitelist-phonebook` in the Dial rules
  group) and adds, edits and removes one number at a time: `kcc nvox filters|filter-add|filter-edit|
  filter-remove`, the read `call_filter` of `kcc_nvox_read` and the operations `filter_add`, `filter_edit`
  and `filter_remove` of `kcc_nvox_write` (the member `option` names the list, `item` the line, `values`
  the number or, for an edit, the old and the new). A number is digits with an optional leading `+`, at
  most 32 characters, checked in the domain before anything is sent; the line must be listed with that
  exact spelling, an entry that is there is not added again, one that is not there is not removed, and a
  list never outgrows the 128 bytes the router's option takes. The router has one text for each list, so
  an entry is one line that sets the whole text, read back by its own words with the lines of the SIP line
  beside it, and the removal of the last entry is the `no` form of the option. The numbers are private:
  kcc's own log lines, audit entries and refusals carry none (a message the router itself returns is not
  checked; the `Debug` text of a configuration read or of a plan operation does hold them, and kcc logs
  neither). The router's own phone book
  keeps its read (Call history page) and the catalog has no command to add, edit or remove one contact
  (only `phonebook import` and `phonebook delete`), so kcc offers none. The migration copies a list of
  one number (its review says the number is private) with the switches of that list; a list of several
  numbers holds a `|`, which the catalog's line check refuses (as it does in a `digit-map`), so it is left
  out as unsupported and set by hand. The switches of a list that is not sent, because it is unsupported
  or because you left its line out of the plan, are held with it and cannot be included by number, so the
  migration never enables a source's whitelist without sending its numbers. **Assumed, not verified on
  hardware:** that the text of a list is numbers separated by `|`, and the shape of `show rc nvox` for a
  list.
- **On-demand connections.** The connection type of an Internet connection ("Always on" or "On demand",
  the router's `standby enable`) and the time the router tries to connect (`standby timeout`, 10 to 3600
  seconds, default 600) can be read and changed for any interface that has a priority, VPN connections
  included: the Connection type table on the Internet page, `kcc wan on-demand-list`, `on-demand <name>
  on|off`, `on-demand-timeout <name> <seconds>` and `on-demand-timeout-reset <name>`, and the `on_demand`
  and `on_demand_timeout` operations of `kcc_wan_write` (`remove` resets the time) and `on_demand` of
  `kcc_wan_read`. The change on the connection kcc reaches the router through is a management change
  (confirmation and the fail-safe timer). The connect time needs KeeneticOS 5.0 or later. The migration
  copies both lines with their interface. Not yet verified against a real router.
- **PPPoE Host-Uniq (KeeneticOS 5.2).** The Host-Uniq tag a PPPoE connection sends can be read, set and
  cleared: the Host-Uniq row of a connection's settings on the Internet page, `kcc wan host-uniq-list`,
  `host-uniq <name> <hex>` and `host-uniq-clear <name>`, and the `host_uniq` operation of
  `kcc_wan_write` (`remove` clears it) and of `kcc_wan_read`. The tag is an even number of 2 to 64
  hexadecimal digits, checked once before anything is sent and sent in lower case; the connection must be
  listed as a PPPoE connection under exactly that name, and the other connections' tags are read back
  beside it. A wrong tag can stop the session, so the change on the connection kcc reaches the router
  through is a management change (confirmation and the fail-safe timer). The migration copies the line
  with the interface. The line's shape is assumed: no capture holds it.
- **OpenVPN and WireGuard import (KeeneticOS 5.2).** The router fetches a profile from a URL and makes the
  connection from it: Add tunnel on the VPN page (kinds OpenVPN and WireGuard), `kcc vpn import
  <openvpn|wireguard> <name> [--up]` and the kinds `openvpn` and `wireguard` of `tunnel_add` in
  `kcc_vpn_clients_write`. The address is a secret (it can carry a token): it is never a command-line
  argument (`--password-file`, `KCC_PASSWORD` or a prompt), never shown again by the page, and in no plan,
  log line, audit entry, error, tool result or page. Only an `http` or `https` address of at most 256
  URL characters, with no user name or password, a port from 1 to 65535 and a host the router would fetch
   from the internet, is sent; anything else is refused first. Refused hosts are `localhost` and names below
   it, the router's own address as kcc reaches it, and every loopback, unspecified, broadcast and multicast
   address, in any spelling a URL parser reads as such an address (decimal, octal, hexadecimal, short and
   IPv4-mapped forms, one trailing dot). Private addresses (RFC 1918, link-local, carrier-grade, unique-local
   and other LAN ranges) are accepted. kcc resolves no name: a name that points at a loopback or unspecified
   address (`127.0.0.1.nip.io`) is not refused, and neither is a router reached by a name that the URL
   spells differently. The connection is imported down, read back, and brought up as a second change
  when asked; a failed import that made the connection removes it, but only while it still holds what
  the import left. An import over a connection that exists replaces its keys and peers: it is a
  destructive change, never removed on failure, and the message says it may have been replaced. The import is
  an action and is not migrated; the interface it made is. The command's shape and behaviour are assumed:
  no capture holds it. The configuration-text masker of the migration plan, the configuration page and the
  presets hides the address of an import line too.
- **`kcc-capture --auth-mode <auto|ndw2|ndw4>`** pins the sign-in scheme of a capture (default `auto`,
  as before), so a capture can use ndw2 on a router whose ndw4 offer kcc does not use.
- **A failed ndw4 sign-in names the request that ended it.** Next to the `sign-in failed` line kcc
  logs one WARN `ndw4 exchange failed` (identical lines within a minute collapse) with `phase`
  (`1`, `2`, `3`, or `check` for the `GET /auth` that proves the session), `status` and
  `status_class` of the router's answer (absent when none arrived), `kind` (a class such as
  `device_error`, `signature_mismatch`, `status_not_ok`, `not_base64`, `cost_over_ceiling`, or the
  class of a transport failure), `set_cookies` (how many `Set-Cookie` headers that answer carried)
  and `challenge_cookies` (how many the first 401 carried). Names and counts only: never a header,
  body, cookie, nonce, salt, proof or login. The errors the exchange returns are unchanged.
- **Published web applications: add, change and remove as a whole.** The KeenDNS page's proxy entries
  (`ip http proxy <name>`) are added with their destination (an address, a MAC address or a host name,
  a port and `http`, `https` or `connect`), the redirect of HTTP to HTTPS, the KeenDNS domain and who may
  reach them from the Internet, changed (destination and both options) and removed:
  `kcc keendns add-proxy|set-proxy|remove-proxy`, the operations `proxy_add`, `proxy_options` and
  `proxy_remove` of `kcc_keendns_write` (they replace `proxy` and `proxy_upstream`), and the Web dialogs of
  `/system/keendns`. An addition is two changes: the entry is built (its destination, options and, for a
  password protected one, `auth`) and read back, and only then published with `security-level public`;
  a failure after a line went out removes the entry again, but only when the router lists it holding no
  more than the addition set (or, once built, exactly what it set), and the page, the command line and MCP
  say what is left ("created and removed again", "could not be removed: remove it by hand", "may be
  reachable from the Internet"). A name the router lists in any letter case is refused before a request, so
  is a hostile name or host; a change names the entry as the router lists it, and the lines it sends are
  read back with the other entries' lines. A change that asks for what the entry already holds is refused.
  Every change is a management change (confirmation and the fail-safe timer). The migration holds an
  entry's `upstream` line for review (the device belongs to the source network) and copies its other lines.
  The commands are from the manual and the capture of the entries' shape; their effect on a real router
  is not verified.
- **File manager refuses system storage (fake router only).** `erase`, folder removal and `copy` (both sides) refuse, before any request and on the Web, the CLI and MCP alike, a volume that `show media` does not list and any name starting with `startup-config`, `running-config`, `default-config` or `firmware` (case ignored; a prefix match, so a trailing dot does not escape it); reading is unchanged.
- **Dashboard Storage and Domain name cards.** A router's dashboard shows up to six volumes of
  `show media` (label, used space with its share, free space and size, and how many there are
  when the router has more) and the booked KeenDNS name with whether its addresses are up to
  date. The poller reads `show media` and `show ndns` on every heavy round of the dashboard's
  default cadence (no longer `show media` only with a metrics subscription); a read that fails
  shows "not available" in its own card and leaves the rest of the dashboard as it was. Both
  cards are read-only and follow the live stream like the other dashboard panels.
- **KeeneticOS 5.2 command catalog.** A router on 5.2 (release `5.02.C.2.0-1` is 5.2.2) now has its own catalog,
  built from the 5.2 manuals, instead of the 5.1 one: the commands 5.2 adds (hotspot filter profiles,
  `ip policy dns-proxy route`, ...) validate on 5.2 and are refused before sending on 5.1, 5.0 and 4.3. The
  commands the 5.2 release notes name and no manual documents yet (configuration backup password and
  status, tracked objects, the lockout-policy reads, `mws member wlan disable-band`, `pppoe host-uniq`, the
  OpenVPN and WireGuard profile imports, DSL statistics) are in it as `release-notes` commands, unseen on a
  router. The tier stays `documentation-based`. `crates/kcc-testkit/capture-paths/waves-5-2.txt` lists the 5.2 reads
  for the next read-only capture.
- **The 5.2 command catalog also comes from a router.** A KN-1811 on 5.2.2 was walked through its own `help`
  completion (read-only, value-free tree: keyword paths, syntax hints and executable flags) and
  `cargo xtask catalog from-router --version 5.2 --tree <file> --model KN-1811` merged it into `catalog/5.2`
  as it did for 5.1: 147 commands no manual documents (`source: router`, 139 with a synopsis from the router's
  hint, 41 reads and 106 actions, in families such as `nvox`, `monitor`, `authentication`, `discovery`) are
  added, and the manual and release-notes commands are unchanged. Reads the 5.1 catalog knew only from the
  router (`show system caption`, `show nvox info`, `show ntce summary`, ...) now validate on a 5.2 router;
  a raw `kcc_rci_execute` or `kcc_cli_parse` of such a command gets typed arguments and a risk class
  (the families no manual documents stay destructive, every credential argument is a declared secret).
  `hidden` and `absent_on` are not recorded for 5.2: they need a `help` probe of each path, which has not
  been made, so the 22 reads only a probe found on 5.1 (`show ipv6 conntrack`, `show ip hotspot chart`,
  `show ntce chart`, `show ntce group-chart`, `show nvox status`, ...) stay unknown on 5.2. The tier of 5.2
  stays `documentation-based`: the tree is read on one router, not a hardware test. The planners' replay
  test no longer expects a 5.2 router to refuse `monitor capture`, `nvox` and `service nvox`.
- **File manager and file permissions (fake router only).** A Files page
  (`/ui/r/<router>/system/storage/files`) lists the router's volumes and directories, makes a
  folder, removes an empty one, copies a file, erases a file and shows a file's text, and a
  Permissions page (`/ui/r/<router>/system/storage/access`) sets and removes the rows of
  `access <directory> <user> <mode>`. The same are `kcc storage files|view|mkdir|rmdir|erase|copy|access|access-set|access-remove`,
  the reads `storage_files`, `storage_file` and `storage_access` of `kcc_system_read` and the
  operations `mkdir`, `rmdir`, `erase`, `copy`, `access_set` and `access_remove` of `kcc_storage_write`.
  A path is `<volume>:/<name>/<name>` and is parsed once, in the domain: a traversal, an empty name, a
  space or a quote is refused before any request. The router's own listing must show what a
  change names with its exact spelling (a case variant is refused), a listing is cut at 500 rows and a
  file's text at 64 KiB, a file over 1 MiB is not asked for, and the text is shown only to a role with the destructive
  permission (a file can hold a password hash or a key, which only configuration text is redacted of), with the secrets of configuration text replaced. `mkdir` and `rmdir` need the write permission, `erase` and
  `copy` the destructive one and the router name typed; each is read back from the listing of the
  directory that holds the item (a copy to a name the directory already lists is refused, so the listing proves the copy; erase the old
  file first). A permission row is read back from the
  configuration with every other row kept. Every shape here is assumed: the commands are not `show` reads,
  the owner keeps them off a real router and nothing in the capture holds them, so only the fake router
  (which keeps a file system for them) has run them; `printer` stays under Applications. Migration copies a
  permission row by its own rule; files are never migrated.
- **Wireless ISP (a Wi-Fi station as the internet connection).** A Wireless ISP table on the Wi-Fi page
  (`/ui/r/<router>/wifi`) lists the stations of the router's own radios (`WifiMaster<n>/WifiStation<m>`)
  with their network, security, whether a password is set and whether they are connected, and the
  buttons Connect, Forget, WPS and WPS status; `kcc wifi uplink list|connect|forget|wps|wps-status` and
  the `uplinks` and `uplink_wps` reads and the `uplink_connect`, `uplink_forget` and `uplink_wps` writes
  of `kcc_wifi_read` and `kcc_wifi_write` do the same. A connection takes the network name, its security
  (WPA2, WPA3, OWE or open), the password where the security has one and an optional provider name; every
  rule on a value is checked once in the domain planner, the station must be listed with the router's exact
  spelling and hold no connection yet, and nothing is sent for a field that breaks a rule. The lines that
  build the connection go as one change, down and read back; only a built station is brought up, by a
  second change. A change that fails after the build is followed by the removal of what the build set, only
  while the station still holds it and nobody changed it meanwhile, and the error says whether the station
  was cleared again, could not be cleared, or holds a connection kcc did not make. Forget brings the
  station down and clears its network, password, security and description, and asks for the station's
  name on the Web; both are a management change (confirmation and the fail-safe timer) when the station
  may carry kcc's own connection to the router, and the verdict fails closed. The station's password is
  stored encoded, shown only as set or not set, and never read back. Migration copies a station's lines
  to a target that has a station of the same name and holds the whole station when its password line is
  not sent. The router has no scan command kcc can validate (the catalog knows `interface mobile scan`
  only), so kcc offers no scan for networks; the WPS answer and the lines of a configured station are
  unchecked on hardware.

- **Packet capture, cable test and self-test.** A new Capture tab (`/ui/r/<router>/system/capture`) and a Cable tab (`/ui/r/<router>/system/cable`),
  `kcc monitor rules|status|set|start|reset|cable-test|cable-result|self-test`, the reads `rules`,
  `status`, `self_test` and `cable_result` of `kcc_diagnostics_read` and the new tool
  `kcc_monitor_write` (`rule`, `start`, `reset`, `cable_test`); starting a diagnostic job, a capture
  change or a cable test needs the `Diagnostics` permission (see Changed), and the tool count cap of the MCP tests rises from 81 to 82. A rule (`monitor capture interface <name> ...`: direction,
  buffer, size and duration bounds, frame size, filter, promiscuous and monitor mode) is validated once in the domain planner, names an interface the router lists in its exact
  spelling, is read back line by line with the lines beside it and never starts the capture; Start is
  a plan of its own that refuses a rule with neither a duration nor a size, and a capture that
  already runs, and is read back from the router's status of that interface. The catalog classes the
  capture commands destructive (a capture writes to the router's storage), so the rule, Start and
  Reset need the destructive permission and the router name typed. Reset stops the capture and drops
  the rule and its data. The cable test of an Ethernet port takes its link down, so it is always a
  management change (confirmation and the fail-safe timer). The result of the test and the
  self-test are shown as the rows the router answers (their shapes are not captured). Migration
  skips the lines of a capture rule, as before (the storage directory is bound to a volume and
  `enable` would start a capture on the target); the storage directory itself is not settable,
  because the catalog cannot build the `output-directory` command. The command words of the capture, its
  reset and `enable` are unchecked on hardware.

- **Wi-Fi monitor and client traffic charts (read only).** A Wi-Fi monitor page
  (`/ui/r/<router>/wifi/monitor`) draws a radio's channel utilization and the spectrum of a channel
  over time and lists the radio's channels; a traffic page (`/ui/r/<router>/clients/traffic`) ranks the
  clients that moved the most traffic and draws one client's traffic over time. The same reads are
  `kcc wifi channels|utilization|spectrum` and `kcc clients traffic-summary|traffic-chart|traffic-series`
  on the command line and the reads `channels`, `channel_utilization`, `spectrum`, `traffic_summary`,
  `traffic_chart` and `traffic_series` of `kcc_wifi_read` and `kcc_clients_read`. Nothing is
  changed on the router. A radio is named in the router's exact spelling, the attribute and detail go
  through the catalog, and a refusal is made before any request is sent; a series keeps its newest 600
  samples and a ranking its first 100 rows; a router model that lacks a chart says so. The router
  refused these reads in the capture of a KN-1811 on 5.1.10 (they need arguments), so their answer
  shapes are assumed from the manuals and unchecked on hardware.

- **IPv6 firewall and pinholes.** The Firewall tab gains an IPv6 page (`/ui/r/<router>/firewall/ipv6`,
  with the lists applied to interfaces and the UPnP pinhole table), the NAT tab an IPv6 pinhole page
  (`/ui/r/<router>/nat/ipv6`), the CLI `kcc firewall ipv6 ...` and `kcc nat ipv6 ...`, and the MCP
  tools the operations `ipv6_rule`, `ipv6_binding`, `ipv6_pinhole` and the reads `ipv6_access_lists`,
  `upnp_pinholes` and `ipv6_pinholes`. A rule (`any`, an address or a prefix on each side, an exact
  port or range for TCP and UDP) is added to a list that its first rule creates; applying the list to
  an interface is a change of its own, so a rule never filters before somebody applies its list.
  Every value is parsed once in the domain planner, an interface or list is named with the router's
  exact spelling, a rule or pinhole the router lists is not added twice, an addition or removal
  that another listed rule or pinhole begins with is refused, and each line is read back with the
  lines beside it. A list applied to the interface kcc reaches the router through (or one that is
  applied to it) is a management change. Migration holds a pinhole whose interface the target lacks
  and copies the others; IPv6 rules, bindings and the position-bound `ipv6 static rule <n>` lines
  stay held for the operator. The catalog's `no` form of an IPv6 rule and binding comes from an
  overlay (`[[prefix_no]]`) and is unchecked on hardware.

- **Tunnel connections: PPTP, L2TP, SSTP, OpenVPN, IPIP, GRE, EoIP and IPv6-in-IPv4.** The VPN
  page has a Tunnels tab (`/ui/r/<router>/vpn/tunnels`), `kcc vpn tunnel-list|tunnel-add|
  tunnel-remove|tunnel-enable` and the `tunnels` read and the `tunnel_add`, `tunnel_remove` and
  `tunnel_switch` writes of `kcc_vpn_clients_read` and `kcc_vpn_clients_write`. Adding a connection
  takes its kind, its name (the kind's prefix and a number), its server or far end and what the kind
  needs (a login and a password; a near end, an address and an EoIP number); every value is checked
  once, by the domain planner, before anything is sent. The connection is built down, read back line
  by line (its server and password as stored and different from what was there), and only then
  brought up, as a second change; a change that fails is followed by the removal of the connection
  when the router still lists it holding what the addition set, and the message says exactly what is
  left. Bringing a connection up or down and removing it name it as the router lists it, in that
  letter case, and are management changes where it may carry kcc's own connection. Removing a
  connection is destructive, as `kcc vpn delete` is (the router's name typed in the Web,
  `--confirm-destructive` on the command line); only the removal that undoes a failed addition runs
  under the addition's write permission, and it leaves a connection alone whose server, password,
  address or any other setting somebody changed after the addition built it. The server and
  the far end are secrets: shown as set or not set (the connections tab, `kcc vpn list` and
  `kcc_vpn_clients_read` report a PPP server as set, never by name), masked in the interface
  reads, in every raw read and in the configuration redaction, copied by a migration through the secret handling, which holds a
  connection whose secret line is not sent whole. An OpenVPN connection is listed and managed but
  not added (the catalog has no command for its profile), and an IP tunnel is refused on a KN-1811
  on 5.1, whose catalog lacks `interface tunnel`.

- **File sharing and media: the SMB server and its shares, WebDAV, DLNA, the torrent client,
  udpxy and printers.** kcc had no page for the router's file-sharing family. The Network section
  now has Applications (`/ui/r/<router>/apps`), `kcc apps ...` and the MCP tools `kcc_apps_read`
  and `kcc_apps_write`. For each application the router has (the KN-1811 on 5.1 has no DLNA
  server, torrent client or udpxy, and the page says so), it shows the service, the switches and
  the settings, and offers each change: start or stop a service, switch `automount`,
  `map-hidden`, `permissive` and WebDAV's `enable` and `permissive`, set WebDAV's level, the
  DLNA, torrent and udpxy ports, names, folders and interface, add and remove SMB shares and DLNA
  directories, and switch a printer's two-way communication and status polling. A share is named by
  one plain word and a place `<volume>:/<path>` that cannot climb out of its volume; every value
  is checked once in the domain planner for the Web, the CLI and MCP, a name or place that could
  become a second command is refused before anything is sent, and each line is read back from the
  running configuration with the lines beside it. A removal names the row the router lists, so
  another letter case is refused as absent. Whatever opens files to more of the network is a
  management change (confirmation and the recovery timer): starting or stopping the SMB, DLNA,
  torrent or udpxy service (the shared rule of the services page, now also for these four),
  switching on `automount`, `permissive` or WebDAV, a WebDAV level of `public`, a remote control
  open to the Internet, an interface to listen on, a share while the SMB server is permissive and a
  directory while the DLNA server runs; the catalog classes WebDAV's lines as management in both
  directions. The users that may use file sharing (the `cifs` tag) are listed by name, never with a
  password. Migration copies the options and services, holds a WebDAV level of `public` and a remote
  control `rpc-port <port> public` for review, holds each share, DLNA directory and
  downloads folder (they name a volume the target may not have) until you include it, holds an
  interface the target lacks, and leaves printers as hardware. Taken from a real KN-1811 on
  5.1.10: `show rc cifs`, `show cifs`, `show rc printer` and `show printers`; everything else
  is built from the catalog and marked assumed.
- **A role holding `RevealSecrets` can reveal a WireGuard connection's private key and its
  peers' preshared keys.** kcc showed them only as Set or Not set. On the Web UI the peers
  page of a connection has a Reveal keys action for such a role (a POST with the CSRF token,
  answered with a dialog and `Cache-Control: no-store`, audited as `web.wireguard_reveal`
  with the router and the connection and never a key); `kcc vpn list`, `kcc interfaces list`
  and `kcc interfaces show` print the keys and MCP `kcc_vpn_clients_read` and
  `kcc_interfaces_read` return them, to a principal holding the permission on that router.
  Any other role still gets Set, Not set or `<redacted>`, no other secret becomes readable
  by it, a peer the router lists twice or a key it does not report shows no value, and the
  keys are held as secrets that `Debug` never prints. Existing tests whose principal is an
  administrator now expect the keys: the CLI `interfaces` read and the MCP VPN read.
- **`kcc-capture --paths-file` captures chosen read paths in the same capture.** The capture
  tool read a fixed list, so work on a family it did not name had to guess the router's
  answer. A file of catalog paths (one per line, `show ...`, `show rc <configuration path>`,
  `show sc <configuration path>`) is now validated with the router's own catalog, refused as a
  whole before any item is read unless every path is a read, and then read at two requests a
  second, anonymized, checked and written like the fixed items; a read the router refuses is
  recorded as skipped. `crates/kcc-testkit/capture-paths/waves-bcd.txt` lists the reads the
  Wi-Fi, segment, system, mesh, diagnostics and application work needs.
  `--no-config-download` leaves out the two configuration downloads (`GET /ci/running-config.txt`
  and `GET /ci/startup-config.txt`), which are file downloads and not RCI reads: no `/ci/`
  request is sent and the manifest lists the two items as skipped with a new status,
  `not-requested`; use it unless the router's owner has permitted those downloads.
- **`kcc-capture` stops on a failing router, refuses more reads and hides more.** For a run
  against a real router: the fixed list now stops at the first failure that is not the router
  refusing one read (a rejected session, a server error, a dropped connection, a cut-off answer),
  signs out once when a session is still open (best effort), exits 1 and writes nothing, instead of asking for every remaining item; a
  paths file may not list `show running-config`, `show startup-config`, `show site-survey`,
  `show self-test` or `show interface cable-diagnostics`; an `--out` that already holds the
  capture is refused before the first item is read; the directories it creates are owner-only
  (0700) and an existing `--identifiers-out` file loses its group and other permissions. The
  anonymizer no longer relies on a list of exact member names: a member named `pin`, `pwd` or
  `pass`, or ending in `password`, `secret`, `token`, `passphrase`, `psk` or `key` (`api-key`,
  `auth-token`, `access-key`) is a secret; a `login`, `username`, `identity`, `email` or `number`
  string becomes a `user-N` alias that is learned and listed by `--identifiers-out`; and under any
  member name a PEM block, the userinfo or a credential query value of a URL, and a Base64 or
  hexadecimal token of 32 or more characters are replaced (the router's own `index` and
  `checksum` ids stay whole). The self-check reads every written file by the same rules and
  refuses a capture that kept one, learned or not.
- **`show rc` and `show sc` read a configuration subtree as a raw read.** Reading a setting
  with a raw GET is refused because a setting's class is the class of changing it, so an
  administrator had no raw way to read a node such as `ip http` as a tree. `kcc rci get show rc
  ip http`, `kcc rci post --data '{"show":{"sc":{"system":{}}}}'`, MCP `kcc_rci_read` and the RCI
  console now accept `show rc <path>` (running configuration) and `show sc <path>` (startup
  configuration) when the path is a configuration path of the router's catalog. The request is a
  read (the Read permission), never an action, a `no` form or a value, is sent as one root `show`
  item, and its answer is masked like every other raw read. A body is bounded (16 nested levels,
  4,096 members, one command word per key, the first 20 problems reported), a command only the
  router lists is readable as `show rc` only inside a namespace the manuals describe as settings,
  and `kcc rci get` takes a nested subtree in `--data` as `kcc rci post` does. The same bounds
  apply to the body of every raw write or read, a batch of many items no longer multiplies the
  cost of a list of suggested words, a member name is shown cut to 64 characters in a problem
  (control and direction characters shown as a replacement character), and a word with an
  underscore (`fq_codel`) reads in the path form. The validator's cost per valid node no longer
  scales with the size of the catalog.
- **Static leases, DHCP pools, schedules, WireGuard peers and every port forward can be removed.**
  A real KN-1811 on 5.1.10 showed that kcc added items it could not take off again. Each of
  these now has a removal on the Web UI, the command line (`kcc dhcp remove-static-lease|
  remove-pool`, `kcc schedules remove|remove-action`, `kcc vpn remove-wireguard-peer`, `kcc
  nat remove-forward`) and MCP (`remove: true` on `kcc_dhcp_write`, `kcc_schedules_write`,
  `kcc_vpn_clients_write`, `kcc_nat_write`). On the Web a lease, pool or schedule asks for the
  item's name typed back, and a WireGuard peer or a port forward for a plain confirmation (the
  peer's whole public key is shown in it), as a static route does; all of them need the role's
  permission and the CSRF token. Removing a WireGuard peer is a plain change like removing a
  route (the Write permission); deleting the connection stays destructive. A key the router
  does not list is refused before anything is sent (Web 404, command line exit 4, MCP
  `validation_failed`); the line sent is the resolved row's whole key, verified by reading the
  router back, and a router that ignores it is reported not applied. A
  pool that is the only one serving a static lease and a schedule a client, rule or access point
  names are refused with their reason. The Port forwarding table offers Remove on all of a
  router's rules, from an interface or from an address and mask, to an address, a host or an
  interface; `kcc nat remove-forward` and `kcc_nat_write` can name those rows (`--to-host`,
  `--to-interface`, `--network`/`--mask`, no protocol or port). `remove: true` on any other
  operation of those tools is refused as `invalid_arguments` before anything is planned, so a
  removal request is never carried out as the add; `kcc_logging_write` and `kcc_storage_write`
  no longer take a `remove` member (nor the schedule members they ignored). Tests derived from the
  code fail when something adds and nothing removes it: every write of the registry whose 5.1
  catalog command keeps a list or is an action, every operation of every MCP tool that is not
  read-only, and every leaf of the command tree named `add`, `create`, `capture`, `install`,
  `bootstrap` or `init` must be a row of the item table (`item_ops.txt`), be backed by the
  registry, or be a row with its reason in `item_exceptions.txt` (a value, an action, a read,
  not an item of the router, removed by a named command, or `DEFERRED`). The Web routes are not
  enumerated: a Web add is checked only through the item table's Web cells.
- **The 5.1 command catalog also comes from the router.** `kcc-capture --complete` walks a
  test device's command tree through the router's own `help` completion (at most two
  requests per second, `help` queries only, stopping at the first status other than 200,
  answer of another shape or answer larger than a router's, resumable, its files always
  created fresh with mode 0600, under the live contract) and writes a value-free tree:
   keyword paths, syntax hints, executable flags and router descriptions.
  `cargo xtask catalog from-router --version 5.1 --tree <file>` merges it into `catalog/5.1`:
  every command has a `source` (`manual` or `router`), the commands no manual documents are
  added with a synopsis and argument types derived from the router's hint, unlisted ones are
  `hidden`, manual commands the router lacks carry `absent_on`, and the RCI-layer nodes
  (`show rc`, `show sc`, `whoami`, `help`, `continue`, `break`, `exec`, `probe`) are in
  `catalog/overlay.toml`. A raw `kcc_rci_execute` or `kcc_cli_parse` of such a command is now
  validated with typed arguments and a risk class instead of being an unvalidated
  destructive call; every password, key, PSK, PIN and token argument is a declared secret,
  and the families no manual documents (`authentication`, `cloud ndmp`, `discovery`,
  `monitor`) are destructive until a human decides. The fake router answers `help` in the
  router's shape (from the catalog of its firmware line, or from a synthetic command tree
  when a test asks for it), and
  `crates/kcc-domain/tests/whole_config/router_tree.txt` classifies every top-level word of
  the router's tree, failing the suite on a new word.

- **Every failed router request leaves one precise log line.** kcc-rci now logs through
  one helper: a failed request is one WARN line with the router's ID, the method, the
  path (query dropped, value-like segments written as `*`), the cause class (`connect_refused`,
  `tls_unknown_issuer`, `timeout`, `http_500`, `router_error` with its ident and code, `decode`
  and so on) and the elapsed milliseconds. Identical lines of one router collapse for 60
  seconds, the next one counting what was left out (`suppressed=N`); a 404 or 405 on a
  resource a router doesn't have, and a cancelled request, are DEBUG. With
  `info,rmcp=warn,rmcp_server_kit=info,kcc_rci=debug,kcc_domain=debug` in `RUST_LOG` (or
  `[observability] log_level`) every request, the sign-in included, logs its method, path,
  status, byte count and time. The lines never carry passwords, tokens, cookies, query
  strings, bodies, values, MAC addresses or names. `deploy/podman/README.md` has a
  Troubleshooting section for the filter, the lines and the Podman options.
- **Decode failures name the command and the field.** When the router answers but kcc
  cannot read the answer, one WARN line from `kcc_domain` carries the command (for example
  `show ip route`), the path of the field (`$[0].field`, with array positions and never
  names or keys), the problem (`mismatch` with the kinds found and expected, `missing`,
  `length`, `not_json`) and never a value. The error text of the CLI, MCP and the pages
  carries the same detail; the "see the audit log" hints are gone, and `RciError` now says
  whether a request failed in transport (and how), with an HTTP status, with a router error
  or while decoding.
- **Reads that used to fail silently log their cause.** The log page's poller, the DHCP
  page's device names, the Components and Storage pages, schedule eligibility, router
  detection, management detection, Telegram's hotspot rows and the telemetry poller keep
  the real error and log it (dedupe included) instead of showing "Unnamed device" or an
  invented transport error.
- **`RUST_LOG` for the command line.** With it set, the short-lived commands (not `serve`
  and not `mcp stdio`) log to stderr; without it nothing changes, and stdout and `--json`
  stay as they were. `kcc router test` and the other commands print the cause in their
  detail line.
- **A name for each router.** A router can carry a display name (`label`) with spaces and
  any script, up to 64 characters: the router form's **Name** field, `kcc router add|edit
  --label` and `--clear-label`, and `label` in a `[[routers]]` table. It is shown on the
  Web pages, in Telegram messages, in the `kcc router list` table and JSON (`label`) and in
  `kcc_routers_list`; the ID stays the key of URLs, logs, metrics, the audit log and
  `--router`. The add form derives the ID from the name (ASCII slug, `router-<n>` when
  nothing ASCII is left, `-2`, `-3` when taken) and lets you edit it. See the upgrade notes.
- **New passwords are typed twice.** The Web account page (the forced first change
  included) and every interactive new-password prompt of the CLI (a user's password, a
  router account's, a Wi-Fi key, a VPN password, the WAN password) ask for the value again;
  a mismatch is refused and the change is not built. A password from a file or
  `KCC_PASSWORD` is not asked twice.
- **The capture covers every read, and keeps the router's own kinds.** `kcc-capture` now
  reads everything kcc's pages and tools read, including the commands that continue over
  several answers (components list and preview, the log stream, ping), stays local, and
  runs two checks before it keeps anything: a fidelity check that fails (exit code 4) when a
  key path or a JSON kind changed, and the privacy self-check (exit code 3). The anonymizer
  keeps every JSON kind. `--identifiers-out` records what it learned in an owner-only file.
  An ignored harness (`live_capture_decode`) replays a capture offline against kcc's decoders
  and compares the committed real-shape fixtures with it. See `CONTRIBUTING.md`.
- **DNS servers can be removed.** Each row of the DNS Servers tab has a Remove action (for a
  role that may change that kind of server) that asks you to type the server's address or URL
  back before it sends anything; `kcc dns remove-https-upstream`, `remove-tls-upstream` and
  `remove-name-server` and the `remove` flag of `kcc_dns_write` (operations `https_upstream`,
  `tls_upstream` and `name_server`) do the same from the command line and MCP. A removal reads
  the router back and fails if the server is still listed or the router's answer cannot be
  read. Removing a server the router does not list is refused before anything is sent: exit
  code 4 on the command line, `validation_failed` over MCP, a 404 on the Web.
- **Static DNS records, domain lists, list entries and DNS routes can be removed.** Each
  record, list, list entry (included or excluded domain) and route has a Remove action on the
  Web for a role that may change it, which asks you to type the record's or entry's domain, or
  the list's name, back before it sends anything; `kcc dns remove-static-host`,
  `remove-fqdn-group` (the whole list, or one `--include` or `--exclude` domain) and
  `remove-route --interface`, and the `remove` flag of `kcc_dns_write` (operations
  `static_host`, `fqdn_group` and `route`) do the same from the command line and MCP. A
  removal reads the router back by the entry's own key and fails if it is still listed or the
  router's answer cannot be read; a key the router does not list is refused before anything
  is sent (a 404 on the Web, exit code 4 on the command line, `validation_failed` over MCP),
  and over MCP a removal of a whole list that also carries `enabled`, `description` or
  `value` is `invalid_arguments`. A route without an interface can't be removed with kcc.
  **Add route** takes a gateway, an interface, `auto` and `reject` on the Web, with `kcc dns
  route --auto --reject` and with the `route` operation of `kcc_dns_write`; adding a domain
  list the router already lists, or a route of a list through an interface it already lists,
  is refused before anything is sent.
- **The first hardware-confirmed firmware.** A KN-1811 on 5.1.10 was read through kcc
  read-only and captured; the read pages, the simulator and the committed fixtures now follow
  its answers (see [docs/FIRMWARE.md](docs/FIRMWARE.md#confirmed-on-hardware)).
- **The new strings in ru, uk, de, be and kk are machine-drafted** and await a native
  speaker's review, like the other messages of those locales
  ([docs/I18N.md](docs/I18N.md), [docs/BACKLOG.md](docs/BACKLOG.md)).
- **Every refused, not-applied or unreadable write logs one warning that names its cause.**
  A change the router refused, accepted without applying (its read-back does not show it)
  or whose answer or read-back kcc could not read logs one WARN, `router write failed`,
  from the one place every surface writes through (Web, command line, MCP, migrations,
  presets, and the disarm of a recovery bracket whose error the bracket drops). It carries
  the router's ID, the catalog family of the write (`user tag`, `ip route`, `raw` for a raw
  line), the cause class (`refused`, `not_applied` or `unreadable`), the resource a failed
  read-back read (`show rc`), and the router's ident and code. It never carries the
  router's message, a name, a value, an address or any part of a raw command; the router's
  own words stay at DEBUG on the pages that show them, with MAC addresses replaced. The Web
  message, and the command line under an armed-timer headline, add one sentence naming the
  class.

- **The command lines complete from the router.** The CLI console and the RCI console's
  Command path field (its words are the line) under the Web UI's explorer list, while you
  type and on Tab, the commands the router's own command line would offer, each with its one-line description, and shows the router's syntax hint where
  a value is typed (arrow keys choose, Tab completes the shared start, Enter takes the
  choice without running it, Esc closes; without JavaScript the form still posts the
  line). `kcc rci complete "show i"` prints the same on the command line (`--json` too),
  and the MCP tool `kcc_rci_help` returns it to an assistant; all three need only the Read
  permission, run nothing, audit nothing and ask the router with one `help` query per
  level of the command. Only command words ever leave kcc: a word is sent once the router
  has listed it as a keyword, so a password, key or name typed in the console, and the word
  still being typed, never reach the router, a log line or the audit log. Answers are kept
  per router and firmware for ten minutes (at most 512), a router is asked at most 30 times
   in 10 seconds, and a router that does not answer `help` is answered from the offline
   command catalog, labelled as such, with descriptions for its entries. What a router answers is bounded: kcc reads the first 1,000
  keywords of an answer (a real router lists about fifty under `show `), each keyword up to
  128 bytes and each description or hint up to 512, and says when it left some out; a
  console lists the first 200 completions with a note that more exist (`truncated` in the
  JSON of `kcc rci complete --json` and of `kcc_rci_help`); and the kept answers hold at
  most 4 MiB as well as 512 answers. The router's keywords, descriptions and hints are
  redacted like every router answer unless the role holds RevealSecrets on the router, on
  the Web, on the command line and over MCP.
- **kcc shows and changes the router's system options.** The router's own interface has a
  caption (header and title), a CDN mode, zRAM, a hardware network accelerator, connection
  tracking limits, per-port speed, duplex, flow control and link aggregation, USB settings,
  and what each LED and button does; kcc had none of them. They are now on the System >
  General page (caption, CDN mode, zRAM, the accelerator engines, the conntrack limits and
  the operating mode, which is read only), on the interface drawer of an Ethernet port
  (speed, duplex, flow control, link aggregation) and on the new System > Indicators and
  USB page (indicator power mode, LED controls, button handlers, the USB settings the router
  lists), with `kcc system ...`, `kcc interfaces speed|duplex|flow-control|link-group`, the
  `kcc_system_write` / `kcc_system_read` operations and `kcc_interfaces_write` for the same.
  Every change is one parser line checked against the router's catalog before anything is
  sent and read back from the running configuration by its own words, so a port setting is
  proven by that port's line and a change that took a neighbour (the other port, the other
  engine, another limit, another LED, press or named setting) fails its read-back, and so
  does a router that ignored the line and kept the old value (an unsized zRAM line also
  needs the sized one gone, and every port link setting (speed, duplex, flow control, link
  group) needs a longer line of the same setting of that port gone, for example
  `flowcontrol on send`, or a `link-group` line with an argument, which the catalog does not
  list and is unverified on hardware); each option the router can reset goes back to its default
  through a removal of the same permission, and removing what is not set is refused. Every
  link change of a port is a management change (confirmation and the fail-safe timer),
  because a router lists its ports behind VLANs and does not say which port carries kcc's
  connection, and a port is found by its name or by the number its row is keyed by; the CDN
  mode, zRAM and the accelerator say they apply after a restart (on the Web, in the
  `kcc` output and in the MCP result), which kcc never does by itself; a button handler
  that restarts or resets the router needs the destructive permission in every letter case,
  and a LED, control, button, press or handler that the router lists in another letter case
  than typed is refused; a connection table below 4,096 entries is refused; a USB setting
  is changed only by a name the router lists. The operating mode read now reads the mode
  selected for the next start, the supported modes and the hardware switch: `kcc system mode`
  and `kcc_system_read` `system_mode` show `active`, `selected`, `supported`, `hw_controlled`
  and `hw_locked`, and keep `mode` (the router's own `mode` where it sends one, else the mode
  in effect, `null` when it sends neither). A migration
  copies `ppe`, `system zram`, the caption, the CDN mode and the conntrack limits, holds
  the LED and button maps and the USB settings with their reason until the operator
  includes them by number, and leaves a port's link settings to the hardware rules (a port
  line follows its port by name and is left out when the target lacks it),
  and the fake router answers these reads and lines in the captured shapes. Not offered:
  the operating mode change (it is a management change that restarts the router role), USB
  port power (the catalog's own synopsis spells `system port`), the LED power schedule, and
  a reset of the connection limit (the router documents no `no` form for it).
- **Wi-Fi networks: options, 802.11r mobility domain and key, add and delete.** The Wi-Fi
  page showed a router's access points and radios but not the networks of its Wi-Fi system
  (the `mws wlan` groups the router's own Access points page edits), so band steering, fast
  roaming (802.11r), radio measurements (802.11k), client isolation, WPS and multi-link
  operation could not be changed and a network could neither be added nor deleted. The page now
  lists them (`kcc wifi network list`, MCP `kcc_wifi_read` op `networks`) with each option's
  state (on, off, or the router's default) and an Edit for each option the role may change, an
  Add a network dialog (id, name, password typed twice, security and segment) and a Delete that
  asks for the network's id; `kcc wifi network option|mobility-domain|
  ft-key|add|remove` and the `kcc_wifi_write` ops `network_*` do the same. A line for a network
  the router does not list is refused before anything is sent (it would create the group), the
  deletion takes only that group and is a management change, with the recovery timer, when the
  segment the network is bound to may carry kcc's own connection, and every line is read back from
  the running configuration under its own network id. The 802.11r mobility domain is four
  hexadecimal digits (empty removes it); the 802.11r key and the Wi-Fi password are write-only:
  Set or Not set on the page, held only as secrets (never in a plan, log line, audit entry or
  `Debug` text), the key read back as stored and different from the one before. The catalog's
  synopsis of `mws wlan ft iapp key` lacked its `ft` word, so a line setting the key could not be
  bound to its request: the catalog and `catalog/synopsis-errata.json` now spell it (an erratum
  may name the firmware lines it applies to), and `mws wlan wpa psk` is a secret argument. 802.11v and
  per-band skip lists have no catalog command or are not offered; the switches on a router that
  lacks the Wi-Fi system component are hidden. A network is added in two verified steps: a
  password the router would refuse (8 to 63 printable ASCII characters, or exactly 64
  hexadecimal digits), a name of 0 or more than 32 bytes, an id outside letters, digits, `-` and
  `_`, an id that differs from a listed one only by letter case or leading zeros and a name the
  router lists already are refused on every surface before anything is sent; the group, name,
  password, security, segment and bands then go as one change that is read back, and the
  network is enabled by a second change only when that is verified; that change is read back
  against everything the build set too, so a network somebody else deleted, or whose name,
  security, segment or bands somebody else changed, is not reported as complete (a replaced
  password is not noticed: only that one is stored). A change the router refuses (it runs the
  other lines of a batch anyway) or whose read-back fails is followed by the removal of the
  network, but only of a network the router lists with the name, segment and security the
  addition set, or with none of them (a bare group): kcc takes the router's state first, reads the networks second, and the removal is refused as a conflict
  when anything changed after that. A build refused before it sent anything (somebody else
  changed the router meanwhile, a permission lost, a backup that failed) sends nothing and
  removes nothing; a failure of the enabling is always followed by that check. A change
  somebody else makes to another setting is adopted and kept when it lands before kcc's last
  refresh of the router's state, ends with the network kcc built removed again (that change
  included) when it lands in the one request between that refresh and the enabling's conflict
  check, and is not noticed when it lands later; a network of that id that holds other values
  (somebody else's, or edited after it was built) is left alone. The error says whether the
  network was not created or is gone again, was created and removed again, was left alone
  because it is not the one the addition built (when the enabling may have been sent, that it
  may be enabled), or was created and could not be removed (kcc sent no command to enable it,
  but somebody else may have; when the enabling itself failed, it is complete and may be
  enabled: remove it by hand); a router that cannot be read after the failure is reported as
  such, and nothing is removed. A change somebody else makes to an option the addition did not
  set is not noticed by that check. Three windows stay that no client can close, because the
  router has no create-if-absent and no conditional delete: a network somebody else creates
  under the same id between the build's own conflict check and the router running the build is
  overwritten by it, and removed with it when a line of the addition is refused; a change that
  reaches the router while the removal is on its way is removed with the network; and a change
  made after the read-back of a line of the enabling is not noticed. Hardware verification of
  the written lines is pending (docs/BACKLOG.md).
- **Radio options: Wi-Fi standard, TX burst, beamforming, MU-MIMO, OFDMA, target wake time and
  spatial reuse.** A radio's settings dialog showed its band, channel, width, power and country
  only. It now also shows the options a 5.1 router keeps in its configuration (read from
  `show rc interface`: on, off, or the router's default where the configuration does not name
  one) with an Edit for each option the router's catalog has and the role may change, and the
  radio's Wi-Fi standard (the compatibility annex the catalog lists); `kcc wifi radio-option` and
  `radio-standard` and the `kcc_wifi_write` ops `tx_burst`, `beamforming_explicit|implicit`,
  `downlink_mumimo`, `uplink_mumimo`, `downlink_ofdma`, `uplink_ofdma`, `target_waketime`,
  `spatial_reuse` and `standard` change them. A radio option is sent for a listed radio only (an
  access point, a bridge or a name the router lacks is refused before anything is sent) and read
  back from the running configuration under that radio. 256-QAM (`vht`) is shown but not
  changed: the router's command tree lists it as an action, so kcc cannot validate the `no` form
  that turns it off. Airtime fairness has no command in the catalog and is not offered. A
  migration copies a radio option with the radio's other lines when the target has the
  radio, and leaves it out, for the operator to include, when the target lacks it or its bands
  differ. The options are offered per model only for the models the catalog lists (a model it
  does not list is shown every option and the router itself refuses one it lacks), and the Wi-Fi
  standard has no `no` form, so it cannot be put back to the router's default from kcc. In a
  migration a Wi-Fi network (an `mws wlan` group) waits for the Wi-Fi system component when
  the target lacks it, its password line as a router prints it (`wpa psk ns3 ...`, whatever
  characters the password holds) is copied as a secret, and its `enable` line is held when the
  password line is not sent, so a network is never applied enabled without its password.
- **Segment options: the multicast DNS relay, the IGMP proxy and IPTV roles, the PPPoE
  pass-through, IPv6 subnets and a content filter per segment.** The router's Segments
  page has these settings and kcc had none of them. Under the segments list,
  `/ui/r/<router>/segments` now shows and changes the multicast DNS relay (on or off,
  enforced), the IGMP proxy (fast leave, a forced version) and each interface's IGMP role
  (upstream, downstream, fork), the one PPPoE pass-through pair, each IPv6 subnet (the segment
  it is bound to, SLAAC or DHCPv6, prefix length, delegated prefix, number) and each
  segment's content filter, with Set and Remove where the item can be added (the pass-through,
  a subnet, a filter, a segment's speed limit). The same is `kcc segments options | mdns |
  igmp-proxy | igmp-role | pppoe-pass | remove-pppoe-pass | ipv6-subnet | remove-ipv6-subnet`,
  `kcc dns filter-assign --remove --interface <name>`, and over MCP `kcc_segments_read` with
  `read_options` and `kcc_segments_write` with the ops `mdns`, `igmp_proxy`, `igmp_role`,
  `pppoe_pass`, `ipv6_subnet` (the last two with `remove: true`) and `kcc_dns_write`
  `filter_profile` with `remove: true`; all need Write like every segment change. Every line is
  read back from the running configuration, and a subnet or an IGMP role also from its own row
  of `show rc` by the subnet's name or the interface; a removal names a row the router lists or
  nothing is sent. The router's `ipv6 subnet ... dns-server` is not offered: the catalog types
  its addresses as a keyword, so no address validates; the servers a router lists are shown. A
  migration copies `mdns`, `igmp-proxy` and `pppoe pass` and sends an `ipv6 subnet` with the
  segment interface the operator mapped; a subnet bind or a pass-through that names an interface
  the target does not have, the plan does not create and the interface map does not send to
  one that does is left out with that reason and can be included by its number. A setting names
  only an interface the router lists, by its id or by the number a port row is keyed by (a
  real router keys its ports by number), and is sent under the id (`bridge0` is refused where the
  router lists `Bridge0`, and nothing is sent), a pass-through joins two different interfaces,
  a filter is taken off only by the exact interface name, and the Web dialog refuses a filter
  kind, an on or off choice, a role, an IGMP version or an IPv6 mode it does not know. An IPv6
  subnet is added as two verified changes, built first and bound to its segment second, and a
  subnet that was there before the call is changed, never removed. A change that fails after
  it may have sent its lines is followed by the removal of the subnet, but only of one the
  router lists still holding the mode, prefix length, delegation and number the addition set,
  not bound before the addition sent its bind and bound to no segment but the one it binds it
  to: kcc takes the router's state first,
  reads the subnets second, and the removal is refused as a conflict when anything changed
  after that. A build refused before it sent anything (somebody else changed the router
  meanwhile, a permission lost, a backup that failed) sends nothing and removes nothing, and a
  subnet of that name that holds other values (somebody else's, or edited after it was built)
  is left alone. The Web, the command line and MCP say whether the subnet was not created, was
  created and removed again, was left alone because it is not the one the addition built, or
  could not be removed (remove it by hand); a router that cannot be read after the failure is
  reported as such, and nothing is removed. A member the addition did not set is not compared,
  so a subnet somebody else made that holds exactly what the addition set cannot be told from
  the addition's. Two windows stay that no client can close, because the router has no
  create-if-absent and no conditional delete: a subnet somebody else creates under the same
  name between the build's own conflict check and the router running the build is overwritten
  by it, and when a line of the addition is then refused it is removed with the subnet kcc
  built unless it holds another value (a bind to another segment, for one); and a change that
  reaches the router while the removal is on its way is removed with the subnet. A subnet is not
  named like a keyword of its own commands (`no`, `bind`, `mode`, `prefix`, `length`, ...).
  Every change is read back as the complete line, with the other lines of its family still
  configured.
- **Speed limits: per client, for every unregistered client and per segment.** kcc could not
  set the limits the router's client and segment pages have. The Clients page now lists the
  limits under its table (a client by MAC address, with its name, rate, upload rate and
  schedule) and offers Limit speed in each client's menu, Set and Remove for the limit of every
  unregistered client, and the Segments page the limit of each segment. A rate is a whole
  number of kilobits per second from 1 to 100,000,000 (the catalog types it with no bound, so
  kcc refuses anything else before a request), an upload rate makes the limit asymmetric, a
  schedule makes it hold only then. The same is `kcc clients speed-limits | speed-limit |
  remove-speed-limit | speed-limit-unregistered | remove-speed-limit-unregistered`, `kcc
  segments speed-limit | remove-speed-limit`, and over MCP `kcc_clients_read` `speed_limits`,
  `kcc_clients_write` `speed_limit` and `unregistered_speed_limit` and `kcc_segments_write`
  `speed_limit`, each with `remove: true` to remove. A change is read back from the running
  configuration and a client's limit also from its row of `show rc ip traffic-shape` keyed by
  the MAC address, so a neighbour's row with the same rate never verifies it; a removal names
  the one row the router lists and refuses an unlisted one unsent. A segment limit is for a
  bridge, which is a segment: a port is refused (a limit left on a port is removed as a
  management change), and a limit on the bridge kcc reaches the router through is a management
  change like any change to it. Setting the limit of every unregistered client is a management
  change too (a confirmation and the router's recovery timer), because whether it covers
  kcc's own path is not known; removing it stays an ordinary write. A change is read back as
  the complete line (a shorter limit over a longer configured row does not verify) with the
  other limits still configured. A migration copies the
  limits and holds a client's limit whose client neither the target nor the source registers.
  Removing the last client limit is verified and reported as applied (the router leaves the
  `traffic-shape` node out with its last row, which was reported as not applied), and a limit
  for a broadcast, multicast or all-zero address is refused before a request.

- **IntelliQoS, the traffic monitor and the application filter.** kcc had no page for the router's
  `ntce` family. The Network section now has IntelliQoS (`/ui/r/<router>/qos`) and Application
  filter (`/ui/r/<router>/filter/applications`) tabs, `kcc ntce ...` commands and the MCP tools
  `kcc_ntce_read` and `kcc_ntce_write`. IntelliQoS shows and switches application
  classification, sets or resets the priority of each category the router lists, switches the
  analyser's memory watcher and debug log, and sets and removes the upstream rate limits of
  Smart Queue Management; a limit is a management change (a confirmation and the router's
  recovery timer) because it can cut kcc off, and removing one is an ordinary write. The traffic
  monitor and the application tables (`applications`, `groups`, `groupsets`, `attributes`,
  `oses`, `hosts`, `status`) are read one page at a time: a page holds at most 200 rows of a
  table or 50 clients with their 30 busiest applications, so a table of thousands of rows never
  becomes one answer. Application filter profiles are created with a kind (block or allow only),
  an optional description and schedule and application and group rules the router's tables
  list, changed rule by rule, and removed; a profile is built and read back first, switched on
  second (firmware 5.1 and later), and a failed addition removes the profile only when the router
  still lists it holding what the addition set, saying what is left. A profile is assigned to a
  client (by MAC address, under the spelling the router lists) or to a segment (a management
  change when the segment may carry kcc's connection), and the assignment is taken away again; a
  profile a client or segment still uses is not removed, an empty whitelist is not assigned and
  an assigned profile is not edited into one (switching it to Allow only, or removing its last
  rule, is refused), and a change of a profile assigned to a segment is a management change like
  the assignment. Every change is read back from the running configuration as the line it wrote,
  with up to eight of the other rows of its family still configured and, for a replaced row, the
  old row gone. A migration copies `ntce` configuration,
  holds a client's assignment whose client neither the target nor the source registers, holds an
  assignment or upstream limit that names an interface the target lacks, and holds a profile and
  its assignments as a whole when one of its lines is not sent; `ntce stats` is not copied. A
  profile name with a space or quote, and the router's `show ntce chart`, `group-summary`, `rrd`
  and `summary` (refused by a KN-1811 on 5.1.10), are not offered.
- **Telephony: SIP lines, the DECT base, phone ports, forwarding, dial rules and the call
  history.** kcc had no page for the router's `nvox` family. The Network section now has Phone
  station (`/ui/r/<router>/phone`), Phone lines (`/phone/lines`) and Call history (`/phone/history`)
  tabs, `kcc nvox ...` commands and the MCP tools `kcc_nvox_read` and `kcc_nvox_write`. Every
  option that has a catalog command and a value to set is one row of a table the three front ends
  share (about a hundred: the DECT base's PIN and polling, a handset's name and profile, parallel
  calls, phone timers and dialling, the phone book's and the call history's settings, the phone
  ports' country and timers, each port's name and volume, the SIP settings every line shares, and
  each line's account, registration, media, forwarding, dial rules and switches); the page shows
  the ones this router's catalog has, each with its value, and the role may change or reset it. A
  value is bounded and spelled in the domain before a request is built (a number inside its range,
  one plain word, quoted text, a keyword as the catalog spells it), and a line, phone port or
  handset is named by the spelling the router lists. A SIP password and the DECT PIN are
  credentials: no read keeps them (the page says Set or Not set), no log, audit entry or error
  carries them, and a change is verified by the stored credential differing from the one before;
  the PIN is a management change by the catalog's class. A SIP line is added disabled and read
  back first (context, `disable`, name, account, password, domain, proxy, transport) and enabled
  by a second change when asked; when a change fails the line is removed again only if the router
  still lists it holding the name, account, domain, proxy and transport the addition set, and the
  outcome says what is left. Removing a line has the add's permission. Clearing the call history
  is a destructive change, and the history and the phone book are read 25 rows at a time (at
  most 100), as the rows the router gives, with nothing of them in a log. A switch the catalog has
  no `no` form for (the DECT encryption and repeater switches, a handset's deny flags, a phone
  port's switches) is shown and cannot be changed, because it could be switched on and never off.
  A migration copies SIP lines and the settings lines share (a password as a secret), holds the
  DECT base, handsets, phone ports and the handset masks of a line as hardware of the source (an
  operator can include all but the masks, which the catalog cannot check and stay unsupported),
  and holds every line of a SIP line whose password line is not sent.
  Handset registration, paging and the phone book's import and delete are not offered. The
  command catalog now places the manual's `nvox` sub-context lines (`nvox sip <id> <option>`,
  `nvox sip-common ...`, `nvox fxs ...`, `nvox phone ...`) and the `no` lines of the commands the
  manual opens with `(nvox)`, which it could not before.
- **Dynamic DNS profiles can be created, changed and removed, and their update state read.**
  The router has a Domain Name > DDNS tab that kcc did not. The Web UI has a Dynamic DNS page
  under System (`/ui/r/<router>/system/ddns`: the profiles with their service, domain name,
  account, whether a password is set and how the last update went, Add profile, Edit and
  Remove), `kcc dyndns profiles|state|updaters|create|remove|service|domain|username|password|
  url|send-address|update-interval` and MCP `kcc_dyndns_read` and `kcc_dyndns_write` do the same
  with the same checks. A profile is created one option at a time, each read back before the
  next, and its service last, as the line that sets it going; a change that fails is followed
  by the removal of the profile when this change made it, and the outcome says exactly what is
  left on the router (created and removed again, created and could not be removed, not made by
  this change). An edit sends only the options you changed: a service kcc cannot set stays
  unless "No service" is chosen, the account, domain name and update URL are compared as
  typed (a change of letter case is sent), and an interval the dialog leaves as it showed it,
  seconds included, is not sent again. The password is write-only on every
  surface (the Web shows Set or Not set) and is in no log, audit entry, plan or error; the router
  stores it encoded. A change to a profile whose domain is the name kcc reaches
  the router by is a management change. kcc sets the services its command catalog lists;
  `dynu`, `regru` and `rucenter`, which a 5.1.10 router also offers, are shown and not settable.
  A migration copies a profile and its password with the other lines of the profile.
- **Wireless access lists can be read and changed per segment and per access point.** The
  router's Wireless ACL tab keeps, on every segment and access point, a type (disabled,
  whitelist or blacklist) and a list of client MAC addresses. The Web UI has a Wireless ACL page
  (`/ui/r/<router>/wifi/acl`: each list with its type, its addresses, Add client, Remove, Clear
  and a type dialog), `kcc wifi acl list|type|add|remove|clear` and MCP `kcc_wifi_read` (`acl`)
  and `kcc_wifi_write` (`acl_type`, `acl_address` with `remove`, `acl_clear`) do the same. An
  address is a unicast client MAC address in any letter case, sent in the router's spelling and
  read back under the exact interface; an interface the router does not list as a segment or an
  access point, a case variant of its name and an address that is not listed are refused before
  anything is sent. A change that can shut a client out (to a whitelist or a blacklist, adding
  to a blacklist, removing from or clearing a whitelist) is a management change when the
  interface may carry kcc's connection, and setting a whitelist over a list with no address,
  which shuts out every client of its interface, is one on any interface (`--yes` on the
  command line, `confirm` over MCP, the confirmation on the Web). Clearing a list sends one
  line per address and continues past a refused line: of three addresses, when one removal is
  refused, the other two are gone, the refused one stays and the change ends with the router's
  refusal. A migration copies the lists with the interface, an access point renamed through
  the map included.

- **Mesh settings, the transition log and the automatic-update policy.** The mesh page lists
  the Wi-Fi backhaul shutdown, the conditional broadcast, the automatic-update switch, channel
  and schedule and each member's update channel, with a removal of a channel or schedule where
  the router keeps one. Switching the backhaul or the broadcast on is a management change
  (confirmation and the fail-safe timer), everything else a plain write, each read back as its
  exact line, with the other members' channels read back as they were; a removal of what the
  router does not list is refused with nothing sent, and a member's channel is one name of at
  most 64 characters. `/mesh/log`
  and `kcc mesh log` read the newest client moves between access points (`show mws log`, at most
  1000 lines, read once and ended by kcc); a read that reaches its 10 second deadline returns the
  records it has with `cut: true` (and a note on the page) instead of an error. A mesh member's
  update channel names that member's node, so a migration leaves it out until it is included by
  number (`bound-mws-member-channel`, like the other settings bound to a device), and a
  migrated `ip http proxy <name> security-level public` is held for review so a copied entry is
  not published without a decision. `kcc mesh settings|log|backhaul|auto-ap-shutdown|
  member-channel|remove-member-channel`, `kcc components auto-update|auto-update-channel|
  auto-update-schedule|reset-auto-update-channel|clear-auto-update-schedule`, MCP
  `kcc_mesh_read` (`settings`, `log`), `kcc_mesh_write` and `kcc_components_write`.
  `mws backhaul shutdown` and the update schedule member are assumed from the catalog.
- **KeenDNS transfer code and access table, client DNS filter removal, connection tracking
  tables, update channels and a dashboard card.** The KeenDNS page lists the published web
  applications with who may reach each from the Internet and changes the mode (a management
  change) or removes an entry, and booking can take over a released name with a transfer code
  held as a secret (a write-only field, `--password-file`/`KCC_PASSWORD`/prompt on the command
  line, `secret` over MCP; never in a reply, the audit log, a request record or a log line,
  checked at TRACE). The page's Get transfer code issues one (`ndns get-update`, an assumed
  command whose effect beyond the code nobody has seen on a router) after a confirmation dialog
  and shows it once to a role holding `Write` and `RevealSecrets`; `kcc keendns transfer-code`
  needs `--yes` and prints the code once on stdout; no MCP tool issues one. A published entry's
  access mode is changed as two changes read back one after the other: an entry is protected
  (`auth`) before it is published (`security-level public`) and closed before its `auth` is
  removed, so a refused line never leaves it more exposed than it was. A first line the router
  refuses means kcc set nothing: the change ends unchanged without reading or undoing anything,
  so an edit somebody else made meanwhile is never put back. The entry is read again right
  before the second change, which is not sent to an entry that no longer holds what the first
  made; when the second change fails the first is put back only when the router still shows
  exactly what it set, and the Web, command line and MCP say what is left (unchanged, restored,
  left private, not ours, unread). RCI has no conditional write, so four windows stay open: an
  edit between a change's own conflict check and the router running its line, an edit while the
  restoring change is on its way, an edit after the second change's read-back, and a first change
  that failed after the router accepted its line (a read-back, the connection), which is put back
  when the entry then holds exactly what it set and so cannot be told from somebody else's
  identical edit made in the same instant. A line that sets what the entry already holds is not
  sent, and the other entries' lines are read back as they were. The DNS filtering tab lists the filter assigned to each
  client and removes one (`kcc dns filter-assign --remove`, `kcc_dns_write` `remove`), read back
  as that client's row gone and the other clients' rows kept; the line names the client in the
  router's own spelling, whatever case was typed. `/nat/conntrack/ipv4|ipv6`, `kcc nat conntrack` and `kcc_nat_read`
  `conntrack_ipv4|conntrack_ipv6` show the router's connection tracking tables 200 a page (the
  IPv4 table is an assumed shape); a table over the 8 MiB the client reads is `response_too_large`
  over MCP. The mesh channel dialog offers what the router's `components list-sandboxes` names
  among the catalog's channel words. That command is a write-class action of an assumed answer,
  so it runs as an audited change (`web.mesh_channel_list` and the workflow's own entry; a role
  that cannot write is refused, and the refusal is audited): only that dialog, opened by a role
  that can write, sends it, and no page load, command or MCP read does. A router whose catalog
  lacks the command is not asked, and one that refuses it is offered the catalog's words. The
  dashboard gains a "Clients by segment" card whose label does not depend on the order of the
  hosts. The application filter
  assignment is the `ntce` family's (see the IntelliQoS and application filter entry).
- **Bridge members and WireGuard status on the Interfaces page.** The table gains a Bridge
  members column (each member of a bridge, one per line, a member whose link is down marked, at
  most 24 listed and the rest counted) and a WireGuard column (the connection's status word, how
  many of its peers are online, the freshest handshake of any peer and the bytes received and sent
  by all of them). Both are read only, come from the one `show interface` read the page already
  makes, leave out every key (the router's public key and each peer's stay in the VPN page) and are
  shown in the six languages; the filter also finds a bridge by a member's name. No write, no
  migration rule: the columns report running state. The members and the WireGuard node are decoded
  by `kcc_domain::interfaces::columns`. The fake router now reports the `bridge.interface[]` shape of
  the capture for the bridges it configures (the link is assumed, see its `BEHAVIOUR.md`).

### Changed

- **Diagnostics have their own permission.** A new `Diagnostics` permission (the fourteenth) is
  needed to start a ping, ping6, traceroute, ARP ping or iperf3 job, to set, start or reset a
  packet capture and to test a cable, on the Web, the CLI and over MCP alike (a capture change also
  keeps needing `Destructive`); reading their results and status needs only `Read`. Until now a
  read-only role could start a diagnostic job. The built-in `operator` and `admin` hold it and
  `viewer` does not. **Existing custom roles that hold `Write` are granted it once**, so the
  upgrade does not break them: the first start rewrites `roles.json` from schema 1 to 2 (after a
  `pre-migration-1-<time>/` copy of the state directory), adding `Diagnostics` to every stored
  role with `Write`; a custom role without `Write` is not granted it and is refused a diagnostic
  start (Web 403, CLI exit 10, MCP tool not listed) until an administrator ticks "Start
  diagnostics" on its Roles page, and the built-in roles are unchanged. The Roles page lists the permission in all six languages, and the diagnostics page
  tells a role without it why it has no form. `kcc_diagnostics_write` and `kcc_monitor_write` are
  no longer announced as read-only MCP tools. A role that manages MCP settings can only target a
  role it covers, so an `mcp-admin`-style role needs `Diagnostics` to target `operator`. A start
  needs `Read` as well as `Diagnostics` on every surface, MCP included. A binary older than
  this one refuses the schema 2 `roles.json` as newer than it supports, so a downgrade needs the
  file restored from the `pre-migration-1-<time>/` copy. `RawRci` (raw console, `kcc rci`, the MCP raw tool) still starts
  diagnostics without `Diagnostics`.

- **A command-line role without `Read` is refused before the router is contacted.** Every
  domain command opens a change set, which needs `Read`; a role holding `Write` alone was
  refused only after the session's own reads had been sent, and is now refused first, with no
  request.
- **Secrets are masked in every log line.** `rmcp` writes the arguments of every MCP call
  at DEBUG and every message at TRACE, so a password typed into a write tool, or into the
  completion tool's `prefix`, reached a log line under a bare `debug` or `trace`. Every line
  kcc writes now passes through one writer that replaces the value of a secret-named member
  (`password`, `secret`, `token`, `psk`, `pwd`, `jwt`, `cookie`, `authorization`, `bearer`,
  `credential`, an `apiKey`, a `*_key` and the like), an `ns3` payload, a configuration
  line with a registered secret, and every value typed into an MCP call's `arguments` other
  than `host`, `op`, numbers and flags (the `uri`, `ref` and `reason` a client types are
  hidden too, and an `arguments` that is not an object is hidden whole), with `<redacted>`.
  A record above 256 KiB is masked up to that size and hidden after it. Any `RUST_LOG` or
  `[observability] log_level` is served; a filter that asks `rmcp` for more than INFO
  (a level above INFO, an `rmcp` directive, a span or field directive such as
  `[serve_inner]=trace`) logs one WARN at start saying the values are masked, written
  straight to the log so no filter can drop it. `[observability]
  reveal_secrets_in_logs = true` (default `false`; read at start; no environment variable
  or flag) writes them as they are, with one WARN at start. kcc installs its own subscriber
  for this, so `kcc serve` and `kcc mcp stdio` log times in UTC, and the kit's own request
  audit file, `[observability] audit_log_path`, is refused at start (kcc's audit log is
  `[audit]`). A stderr whose reader has gone away does not stop `kcc mcp stdio` or
  `kcc serve`: the lines that cannot be written are dropped.
- **A migration matches hardware-bound lines against the target's own interfaces
  instead of copying them blindly.** The lines of a switch port, a VLAN, a base port or a
  radio were sent by name whether or not the target had that hardware; kcc now looks each
  one up (under the name your maps give it) in the target's `show interface` list, among
  the entries of a hardware kind (switch port, base port, VLAN, radio) named by their own
  `id` (a router keys a switch port by the number on its case; an alias an operator gave an
  interface never counts), and keeps the answer as the line's evidence: copied when the target has it, left out when
  it lacks it, has a radio of other bands, or could not be asked. A VLAN is created by
  the configuration, so a target that does not list it yet still gets it: it is matched
  against the switch it hangs on (its base port), not against its own name. The plan, the
  report (an `evidence` key on each item and a `hardware_bound` count) and the engine's
  reasons show it, and a left-out line can be included. No router model or firmware name
  decides any of it. The `nvox dect` and `nvox fxs` lines are skipped unless included,
  and still masked either way. A saved configuration's `Model` header no longer has to be
  one of four known names; a raw restore compares it, letter for letter, with the `Model`
  header of the target's own configuration (a saved configuration spells the model
  `<brand> <name>`, which `show version` does not print, so that is never compared).
  A radio found on the target by its name only, because its frequency bands or the
  source's were not known, is copied with a reason that says so instead of claiming the
  same hardware.
- **`kcc migrate` and `kcc_migration_plan` can include and exclude lines and print each
  line's hardware evidence.** `kcc migrate plan|report|apply` take `--include N,..` (a
  left-out hardware-bound line, by its `source_index` in `report --format json`) and
  `--exclude N,..`; `apply` refuses a plan made with other lists, and a number the source
  does not have, a number in both lists or an `--include` of a line that is not a left-out
  hardware-bound line is exit 4 naming the number. A line is included by its own number,
  so including one line never includes another that differs only in its last word (phone
  ports, a radio's flag lines, a port's two `switchport mode` lines); the numbers of a
  plan file's phases and of the apply report are the whole source's, whatever `--exclude`
  leaves out. `kcc_migration_plan` takes `include`
  beside `exclude` (`validation_failed` or `invalid_arguments`, nothing written), and each
  item and blocked entry carries an `evidence` member (additive JSON; every existing member
  is kept).
- **The Markdown and HTML migration reports print each item's number.** The number is the
  item's `source_index` of `report --format json`, the one `--include` and `--exclude`
  take: `#N` at the end of an item's parenthesis (Markdown) and as its last paragraph
  (HTML); the rest of the text is unchanged. The message of a plan held by a rule says
  `(item N)` after the source line number, in all six languages.
- **A password hash is copied only to the exact realm of its source.** The hash is
  `md5(login:realm:password)` over the realm's bytes, so a saved configuration's `Model`
  (a preset's source model) and a target realm that differ only in letter case now hold the
  line for a typed password in migrations and presets, like any other realm difference; they
  were read as the same realm and the hash was copied. `docs/MIGRATION.md` says when a hash
  is copied.
- **The migration wizard's review shows what the target reported about each
  hardware-bound line, and lets you include one it left out.** A line bound to hardware
  says, under its reason, whether the target has that hardware, lacks it, has it on other
  frequency bands, or was not asked; above the table one sentence counts the
  hardware-bound lines, those left out and why (the target lacks the hardware, it was not
  checked, or a radio is on other bands). Every row shows its item number (`#N`, the one
  the command line takes) and every Migrate box is named by it and its setting. A line left
  out for its hardware has an unchecked Migrate anyway box: checking it includes the line
  (reason `migration-reason-operator-included`), unchecking it leaves it out again, and the
  choice survives leaving other lines out. The diagnostic capture (`monitor`) has no box, and a box
  posted for it is ignored. The form posts setting numbers only; a secret line stays masked.
  A source router's own radio bands now reach the planner, so a radio the maps leave on a
  radio of other bands reads "differs".
- **Pages say what happened when they cannot read the router.** The one "The router did not
  answer" is now one of: did not answer (with the cause under Details), timed out, sign-in
  rejected, refused by kcc's outbound policy, HTTP error N, the router reported an error
  (its ident and code under Details), the router does not have this setting, the answer is
  too large to show, or the router answered but kcc could not read the answer (the command
  and field under Details). The Web UI, the dialogs that preselect a value and the raw
  restore use the same classes; audit identifiers are unchanged.
- **The mesh page shows what a member reports.** Columns Model, Mode, IP address, MAC
  address, Firmware, Clients and Internet; the Status column appears only when a member
  reports whether it is online (firmware 5.1.10 doesn't). `keenetic_mesh_member_up` is
  emitted only for a member that reports it.
- **The connection table is paged by kcc.** The router ignores `offset` and `limit` and
  answers the whole table, so `show ip nat` is read once and shown 200 connections a page
  (Web), and `nat sessions` of the CLI and `kcc_nat_read` of MCP page it locally. The
  output gains `total` (the number of connections); the table is no longer refused when it
  holds more than 200 rows.
- **The Storage page lists one row per medium,** with a medium's partitions in its row, and
  the VPN servers page shows a **Not configured** pill for a server the router has no
  settings for and its address pool as two rows, **First address** and **Number of
  addresses**.
- **Typed confirmations ask for the router's ID,** not "the router name": the dialogs, the
  scheduled reboot and the Entware SSH actions say "Type the router ID (...)", in all six
  languages. The Segments page explains what a segment is and why only kcc-made segments are
  listed, with a link to the Network page, above its list.
- **The simulator serves the real shapes.** The fake router answers the hotspot, DHCP,
  station, mesh, policy, IPv6 route, storage, USB, schedule, user, service, KeenDNS,
  components, log and VPN-server reads in the shapes captured from a KN-1811 on 5.1.10
  (`crates/kcc-testkit/BEHAVIOUR.md` marks what is captured and what is assumed), and
  continues background commands in the same session by default. Nothing is paged by the fake
  router any more.
- **Machine consumers: output gains keys, none is removed.** `label` (router lists),
  `total` (NAT sessions), `partition` (storage), `mark`, `table4` and `table6` (policies),
  `rx-bytes`, `tx-bytes` and `uptime` (stations), `domain` and `updated` (KeenDNS), `version`,
  `queued` and `group` (components) and the VPN servers' `configured`, `lcp` and `config`
  appear in CLI `--json` and MCP results.

- **One vocabulary for what is running and what is saved.** The Web UI, the CLI, MCP and
  the documentation now say the same thing at every step: a change is "applied on the
  router now" (running configuration, effective at once, undone by a reboot) and
  "not saved to the startup configuration" until you save; after a save it is "saved to
  the startup configuration" and survives a reboot; an operation the router saves itself
  is "applied and saved to the startup configuration at once". The "Unsaved changes"
  badge, banner and toasts, the Configuration page, the confirmation dialogs, the preset
  and migration finish choices ("Keep on the router, not saved", "Save to startup",
  "Roll back"), the scheduled-action notes, the fail-safe timer texts, the MCP tool
  descriptions and the `unsaved` and `persists_immediately` notes, `docs/MCP_TOOLS.md`,
  the user guide, the README safety text and the architecture, security and migration
  documents were reworded. Nothing else changed: no behaviour, message key, JSON field
  or command-line value (`keep-unsaved` stays). The new strings in ru, uk, de, be and
  kk are machine-drafted and await a native speaker's review, like the other open
  items.
- **`kcc_rci_read` refuses any command classed above a read.** A GET of `tools ping`,
  `components list`, `ussd send`, of a setting such as `erase`, `opkg disk` or `ip http port`, and
  the like is refused as `validation_failed` before a request is built: a GET of a path that
  is not a `show` can run the command on the router, so a setting's class (the class of
  changing it) is the class of reading it through this tool. A setting is read with the typed
  read tools or a `show`, and a background action goes through its own tool (`kcc_job_status`
  polls a job). `show nvox try-dial` and `show nvox try-dial-ext` are actions that need Write
  (a GET of them is refused), not reads, and `mws update start` and `mws member update start`
  are destructive like `mws reboot`.
- **`kcc rci get` refuses any command classed above a read.** A GET of `tools ping`,
  `components list` or a setting such as `system country` or `erase` is refused with exit code
  10 before it is sent, and audited as `cli.refused`, whatever the role: a GET of a path that is
  not a `show` can run the command and skips the change workflow, and the command used to be
  refused only to a role without the raw RCI permission, never for its class. A change goes
  through `kcc rci post`; a setting is read with a `show` or a typed command.
- **The Web RCI console's GET refuses a command classed above a read.** A GET of `tools ping`,
  `components list` or a setting such as `system country` is refused by the check and by the
  send with the message that the command does not accept GET requests, before the router is
  asked and audited as a failed validation, as `kcc rci get` and `kcc_rci_read` do: it used to
  run the command without the change workflow. A change goes through POST; a GET of a `show`
  works as before.
- **A migration skips more of what belongs to the source, and holds the rest for you.** With
  the router's own commands in the 5.1 catalog, a migration of a real KN-1811 on 5.1.10
  would have replayed lines no manual documents. It now skips by rule the DECT and FXS
  hardware (`nvox dect`, `nvox fxs`), the source's diagnostic packet-capture settings (every
  `monitor` line: an output directory bound to a volume, a filter with the source site's
  host addresses, an enable) and the update, components and PPPoE actions (`system update
  acknowledge`, `easyconfig components`, `easyconfig pppoe`). It holds `authentication`, `ip
  dhcp relay` and `ip nat to-source` lines, and any other command only the router's own
  command tree has that is classed above a write, as `needs-input` until you leave them out:
  in the Web review, or with `exclude` of `kcc_migration_plan`. `kcc migrate` has no option
  to leave a line out, so it stops until the line is taken out of a `file:` copy of the
  source ([docs/MIGRATION.md](docs/MIGRATION.md)); its message names each held line by its
  source line number and the rule that holds it, never by the line's text. The report
  words a skipped update or PPPoE action as a one-off action, no longer as source identity.
- **TLS uses aws-lc-rs and offers the post-quantum hybrid key exchange first.** Every TLS
  connection kcc makes or accepts (to routers, to log sinks and the Telegram API, the Web and MCP
  listeners, the container healthcheck) is built on rustls with the aws-lc-rs crypto provider
  instead of ring. The provider lists `X25519MLKEM768` first and keeps `X25519`, `secp256r1` and
  `secp384r1` behind it, so a router that stopped using the classical curves for ML-KEM (KeeneticOS
  5.2.2 added it) can still be reached and older routers keep their classical group; no certificate
  or pin check changed. Whether a 5.2 router's HTTPS requires the hybrid group has not been checked
  against a router. The SSH client to Entware (russh) uses the same backend. Building kcc still needs
  only a C compiler (as it did for ring; no CMake, Go or bindgen), and Windows x86-64 builds fall back
  to the crate's prebuilt NASM objects when NASM is not installed. ring stays in the build because
  rmcp-server-kit compiles it, and kcc still uses it directly for the Ed25519 signature of its own
  MCP access tokens and through rcgen for generated certificates. The container's seccomp
  profile now allows `madvise`, which aws-lc-rs uses to mark the memory page its fork
  detection relies on.

### Fixed

- **A failed router read is no longer shown as "none" or "Router default".** The device page,
  the options on the general page, the cable page, the ping-check profiles, the IntelliQoS
  counters and an access point's settings now say that the router could not be read, and why,
  where they showed an empty table, the router's default or nothing; their dialogs do not open
  filled from a read that failed. "None" and "Router default" now mean the router answered so.
