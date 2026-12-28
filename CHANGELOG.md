# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **kcc no longer arms a reboot timer on its own.** The router's fail-safe timer (and the
  scheduled reboot used outside router mode) is armed only when you ask for it for that
  operation: the checkbox in the Web confirmation or `--fail-safe` on the command line;
  default off. When a timer fires the router drops every unsaved change, including unrelated
  half-finished work. Without it, a change that cuts access stays until the router is
  power-cycled. Scheduled actions and account creation never use one; a failed migration or
  preset apply without a timer leaves its lines unsaved instead of rebooting the router; an
  open results page or CLI finish prompt keeps a requested timer alive. The command line
  says before a lock-out-risk confirmation what `--fail-safe` does.
- **MCP arms no rollback timer.** It has no operator session to keep one alive, so the
  `fail_safe` argument is gone, as are the MCP codes `management_*_fail_safe_armed` and
  `router_mode_unknown`. Risky changes still need `confirm: true`, and `confirm_required`
  says there is no rollback timer. `kcc mcp stdio` no longer waits for brackets on exit.

### Fixed

- **kcc says truthfully whether changes are saved.** Real routers do not report it in
  `show last-change`, so kcc said "All saved", hid Save to startup and printed "unsaved: no"
  after every change. kcc now compares the running and startup configurations; the state is
  saved, not saved or unknown on the Web, CLI (`saved_state`), MCP (`saved_state`, `unsaved`
  may be `null`) and in `keenetic_config_unsaved` (absent while unknown). Every page about a
  router shows it in the header, linking to Save, and Save to startup is offered in every
  state. The Entware setup no longer refuses every real router as unsaved.
- **Writes are read back correctly on KeeneticOS 5.2.2.** A read of the whole configuration
  (`show rc` naming no member) answers empty there, and kcc's read-back of accounts,
  services, schedules, logging, DNS entries, KeenDNS, VPN servers, traffic limits, segments
  and internet connections asked for it: a successful change was reported
  `verification_failed` (a new account was removed again), and a removal was reported as
  done without proving anything. kcc now asks for the part the expectation points into, and
  an answer that neither holds it nor says it is not configured proves nothing.
- **A DNS filter profile the router still lists is not reported removed.** KeeneticOS 5.2.2
  can drop a profile's configuration lines and keep the profile in its list, which its own web
  interface shows. kcc checked only the configuration text and reported the removal as done.
  Adding and removing a profile now also read the profile list, and report
  `verification_failed` when it disagrees.
- **A router account password can be set on KeeneticOS 5.2.2.** That firmware reports no
  account password, neither in its configuration nor in `show rc user`, so the read-back
  could never pass: every password set ended `verification_failed` and a new account was
  removed again. When the router reports no password of any account, its acceptance of the
  command now counts, the account is kept, and Web, CLI and MCP
  (`read_back_unreported: true`) and migration or preset results say the password could not
  be read back. A refused command still fails, and a router that reports passwords is read
  back as before.
- **A requested fail-safe timer leaves the router's setting as it was.** Saving under the
  timer committed it and left the fail-safe mode on; it is now turned off and read back. A
  mode that was already on is never disabled or re-armed, and when only the arm's answer
  reveals it, kcc sends no change and no disarm, and says that the arm started a countdown,
  when the router restarts and how to stop it. A failed turn-off names the command to run,
  on the Web run page too, which no longer records a rollback before it is verified.
- **An open results page no longer keeps you signed in.** Its timer renewals and event
  stream do not count as activity, so the session idles out and the renewals stop.
- **A finish turns off only the timer its own run armed**, recorded on the job, with or
  without `--fail-safe`; another timer is left alone and its countdown named. A rollback
  whose restart fails after the timer was turned off says so.
- **A half-made router account is removed.** When the router refuses, or does not apply, the
  password of an account that the same change created, the account is removed again (the Web
  add dialog; the CLI and MCP create accounts without a password and set one as a separate
  step, which creates nothing), and the answer says so, or names the command if it could not.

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

- **The device page shows the indicator power mode, and its Edit opens the editor.** The page said
  "Not reported" whatever was set; it now shows the mode the running configuration holds
  (`system led power shutdown <mode>`), offers Reset only when one is set, and shows the read-failure
  notice when the read fails. `kcc system indicators` and the MCP `indicators` area report it as
  `power`. A settings row with two or more actions (the power row, a general option with Edit and
  Reset, the backup rows of the Security page) placed them in one spot, so a click on Edit hit the
  button on top; they now sit side by side.
- **VPN server interface and address pool changes no longer end as "not verified".** The router
  answers the bound interface as a name and the pool size as text; kcc expected the shape of its
  own request, so an applied change of the PPTP/L2TP, SSTP or OpenConnect server was reported as
  failed. Confirmed from captures of SSTP (5.1.10, 5.2.2) and OpenConnect (5.2.2); PPTP/L2TP is
  assumed to agree.
- **Setting a router account password on KeeneticOS 5.2.2 no longer fails verification for want of
  a hash.** `show rc user` there answers no password, and kcc required an MD5 hash in it. The write
  is now proven by the stored password line of the running configuration changing (not yet run on a
  real router).

- **A failed configuration download no longer takes the LEDs and buttons with it.** The tables,
  their dialogs, `kcc system indicators` and the MCP `indicators` read work as before; only the
  indicator power mode reports the failure (`power_read_failed` in CLI and MCP output).

- **A failed router read is no longer shown as "none" or "Router default".** The device page,
  the options on the general page, the cable page, the ping-check profiles, the IntelliQoS
  counters and an access point's settings now say that the router could not be read, and why,
  where they showed an empty table, the router's default or nothing; their dialogs do not open
  filled from a read that failed. "None" and "Router default" now mean the router answered so.
- **Automatic sign-in to a KeeneticOS 5.2 router works for an account whose password predates 5.2.**
  Such a router holds no ndw4 form of that account and answers the first ndw4 step (the login and a
  client nonce, nothing derived from the password) with 401 and no `X-NDM-Data`. kcc took that for a
  failed exchange and ended `Rejected`, although the router's own web interface then signs in with
  ndw2 and ndw2 works. Automatic selection now does the same: after that answer, and only that one, it
  asks `GET /auth` for a fresh challenge and signs in with ndw2, logging one WARN per client
  (`reason="login_refused"`, never a value). An ndw4 exchange that fails at any other point still never
  continues with ndw2, and `auth = "ndw4"` still refuses such an account (`Rejected`; its WARN says
  `phase=1 status=401 kind=no_data`). Found on a Netcraze Ultra NC-1812 on 5.2.2. The router seems to
  count that refused first step toward its brute-force guard (after one sign-in it listed one source in
  quarantine), so a client remembers the refusal in memory, shared with its background sessions, and
  signs in with ndw2 directly from then on instead of at every sign-in or session expiry. When ndw2
  then refuses the password, the client forgets it and asks ndw4 again at its next sign-in, so a
  password set again on the router (which gives the account its ndw4 form) is picked up. Each client
  (the primary one, the read-only polling one, a detection run) learns it once, and a restart forgets
  it; `auth = "ndw2"` avoids the refused step altogether.

- **`kcc-capture` aliases the ids of the mesh Wi-Fi networks (`mws wlan <id>`).** On a 5.2.2 router
  the self-check still deleted the capture: the id the owner gave a mesh network is spelled like an
  interface description, and the anonymizer had no rule for the keys of `mws.wlan` (in
  `rci-root.json` and `show rc mws`) or of the root of `show mws wlan`, so the id stayed in the
  file as a key. Those maps are now name-keyed like the users, schedules and proxies: each id is
  one `host-N` alias (the alias an interface description or host name of the same spelling has), in
  every answer that holds it as a key or a value and in the configuration lines `mws wlan <id>`,
  ` wlan <id>` inside `mws` and `mws member <member> wlan <id>`. The keys keep their place and count; the
  self-check is unchanged. Not covered: an id of fewer than four characters is not learned, so it is
  aliased only where it is a key of those two maps or follows `wlan` in a configuration line; and a
  `wlan` map inside the rows of `mws member` (the 5.2 `mws member <member> wlan <id> disable-band`)
  has no rule of its own: its keys take the alias of an id the `mws wlan` map names (four characters
  or more, members that are objects).

- **`kcc-capture` no longer refuses a capture because a short interface description equals a key of
  the firmware.** On a 5.2.2 router the self-check deleted a capture with four hits (`rci-root.json`
  and two `show rc` answers): an interface description of four or five ASCII letters was learned
  as a name, and the same letters are also a key of the command tree (`show rc mws`, `show rc
  nvox`, the whole configuration) that the anonymizer cannot rename without changing the router's
  schema. The self-check now skips a short generic name (a host, SSID, user or schedule name of
  fewer than six ASCII letters) in a key of a written JSON file only when that key is, spelled
  exactly so, a command word or argument name of the offline command catalog. The name is still
  replaced wherever it is a value and still refused as a value, as a key no command has (a map the
  owner named), in the manifest, at six or more characters, with a digit, as a secret or a serial.
  A user, host, proxy or schedule called `ssid`, `type` or `name` is therefore delivered with the
  firmware key kept, where it used to be refused. Not covered: a key that the 5.1 catalog lacks
  (a word only 5.2 adds) is still refused, and an owner's data key that is spelled like a catalog
  word of at most five letters is not found.

- **Signing in to a KeeneticOS 5.2.2 router no longer fails with `auth_unsupported`.** A 5.2.2 router
  offers `x-ndw2-interactive` and an `x-ndw4-interactive` that carries only `endpoint` and `data`, no
  `realm`. kcc required a realm, took that header for an unknown scheme and refused automatic sign-in
  instead of using either scheme. An ndw4 offer now needs only its `endpoint` (the exchange never read
  the realm), so automatic selection keeps preferring ndw4 and runs the Argon2 exchange on such a router.
  An ndw4 header without any `endpoint` is passed over for the ndw2 the router offers, with one WARN
  line per client (a router can have up to three: primary, read-only and detection) naming the scheme and the reason (`no_endpoint`), never a header value. An ndw4
  exchange that has started and fails never continues with ndw2, `auth = "ndw4"` never falls back, and
  `auth = "ndw2"` (the router profile setting, `kcc router add --auth`, the Web form) pins ndw2. The
  ndw4 endpoint must also be a path on the router's own origin: it may hold only printable ASCII
  (a TAB, CR, LF, space, NUL or non-ASCII byte is refused), and an absolute URL, a path with a `..` or
  `.` segment (plain or percent-encoded), a backslash, a fragment, a query, an encoded slash or
  backslash (`%2f`, `%5c`) or an empty endpoint is refused (`Rejected`, never a fallback to ndw2)
  before any phase is posted; a double-encoded dot (`%252e`) stays a literal path and the URL kcc
  posts to always keeps exactly the path the router named. The exchange follows three public clients and has not yet been completed against a real
  router.

- **`kcc-capture` no longer deletes a capture whose own output it refuses.** Against a real
  router the self-check refused two answers the anonymizer had written, so a 25-minute read
  ended with exit 3 and nothing kept. A `show` answer keyed by a name that the configuration
  also lists as a map key (`show ip http proxy`: the proxies' names) now gets that name's alias
  as a key too, in any item and at any depth, and the fidelity check reads those keys alike on
  both sides. A name that is also a key of the firmware (a field of an answer, or a word of the
  command catalog: a user, host, proxy or schedule called `state`, `printer` or `ssid`) is not
  written as an alias, so the capture is refused with exit 3 instead of renaming that key in
  every answer; a key that only contains a learned name is refused the same way. The exception
  is a word of the firmware's vocabulary, derived from the answers (a field at three or more
  places, a request word, the first word of a configuration line): it is never learned as a
  name, so it is kept and the capture is not refused. A command word or argument name of the
  command catalog that no answer shows as such a word is refused like any other key. A name
  spelled like an alias the tool writes (`host-7`, `user-3`, `0000-0000`) is replaced like any
  other, but the self-check lists no name of that shape, so such a name that is also a key of
  the firmware is refused by the anonymizer itself (exit 3, "a name of the router has the shape
  of an alias this tool writes"); a name that only starts like an alias (`host-printer`,
  `user-3a`) is an ordinary name. A service's API URL template (`show dyndns updaters`:
  `?hostname={hostname}&password=${password}`) keeps its placeholders (`{name}`, `${name}`,
  `$name`) and a real value of a credential parameter is still replaced. The anonymizer applies
  its secret and name rules to every string again until the text no longer changes (the address
  rules run once: they write documentation addresses), so what it writes is a fixed point of the
  shape rules the self-check applies; a text that never settles ends the run with exit 3,
  nothing kept. Tests over tens of thousands of generated strings pin both. Not covered: a real
  secret that looks like a template placeholder (`password={Hunter2}`, `key=$secret`,
  `token=${abc}`, forty letters in braces) is kept, and the self-check cannot tell it from the
  template; a firmware key that is the only member of an object that holds an object, is no
  catalog word and equals a registered name cannot be told from the one-entry answer of `show ip
  http proxy`, so it is renamed and the capture is delivered; a name written percent- or
  plus-encoded in a URL, a name of fewer than six characters next to a character whose case
  folding adds a mark, a name that is the start of text an alias makes, or part of the marker
  `<redacted>` or of an alias, and an address or MAC glued
  to other runs in a spelling the tool does not rewrite, are not replaced and refuse the capture
  (exit 3; an item whose text never settles is listed `not-settled`); `anon(anon(x)) ==
  anon(x)` is not claimed for text that holds addresses, which are rewritten once.

- **Reading a router's saved configuration for a preset, a migration or an upload works on
  a real router.** A real KN-1811 on 5.1.10 sends `startup-config.txt` with CRLF line
  endings, six `! $$$ ` header lines and an `Md5 checksum` over the exact bytes after
  them, line endings included. kcc recomputed the digest over the text with its line
  endings turned into LF, so no real file ever verified: Presets > New preset > "A router
  of the fleet", the migration wizard's source step, the CLI and MCP preset and migration
  sources, the configuration upload and the raw restore all refused the router's own file
  as "not a router configuration, or its checksum does not match its text". The checksum
  is now verified over the exact bytes of the file (a file with LF endings or without a
  final newline verifies the same way, a file whose digest differs is still refused),
  backups keep those bytes, and the fake router and the capture tool send and record the
  real shape. Every refusal now says why (not text, checksum does not match its text, line
  N does not parse, too large) and logs one WARN with the router, the path (router,
  upload, backup) and the cause class, never a value, a hash or the text. A file whose
  line endings are a bare CR is refused as "line N does not parse" instead of being taken
  as an empty source.
- **A named WireGuard peer's preshared and obfuscation keys are redacted.** A real router
  writes `wireguard peer <key> <name>` and the key under it; the redaction registry expected
  the peer line without a name, so such a key stayed readable in every redacted copy of a
  configuration, migration plan and preview. A line the registry redacts but no rule names
  now migrates as a secret copy (`copy-registered-secret`) instead of a plain default copy;
  the line sent to the target is unchanged.
- **MCP reads at real sizes come back in pages instead of cut to nothing.** At the default
  32 KiB `max_result_bytes`, a full 200-row page of `kcc_nat_read` `sessions` reached the
  client as `{request_id, truncated}` with no rows, and `kcc_clients_read` and
  `kcc_components_read` returned a fraction of 246 clients and 105 components without saying
  how many were missing or how to get the rest. A cut result now keeps `op` and the page's
  `offset` and `total`, keeps as many rows as fit and says how much was dropped (`total`,
  `kept`, `bytes`) and where to continue (`next_cursor`). The read tools take `cursor`,
  `limit` and `fields`, so following `next_cursor` reaches every row once of a table that
  does not change meanwhile (NAT sessions are read afresh for each page, so on a busy router
  a row can shift between pages); a list inside an object answer that is not paged, such as
  the proxy list of `dns_proxy`, is cut without `next_cursor`, and a result whose first row
  does not fit says `oversized_row`. An answer that fits the cap is unchanged, except that
  `fields` now also projects the lists inside an object `value` of `kcc_rci_read`.
- **Changes under the recovery timer work on a real router.** On a KN-1811 on 5.1.10 every
  change that runs under the recovery timer (router users, management listeners and
  services, access lists, static routes, interface up and down, security level and access
  groups, system mode) ended "Nothing was changed, but the router may still be counting
  down" and sent nothing: the timer's read-back looked for an `active` member in the
  `fail-safe` object of `show last-change`, which that router does not have (it reports
  `action`, `time-left`, `unsaved`, `rollback` and `blocked`), so the arm and the disarm
  both read as failed although the router had accepted both. An armed timer is now the one
  that names its `action`, and one rule serves the arm, its keep-alive, the disarm and every
  reader of the timer (the Web configuration page and its commit guard, `kcc config state`,
  `kcc_config_state`, the Entware setup check, the migration and preset settle, the
  `keenetic_failsafe_armed` metric). A router that sends no `action` but a boolean `active`,
  as the manuals of 4.3 and 5.0 describe, is read as before; a router that sends neither is
  never believed armed or off. This is verified on one real KN-1811 on 5.1.10 for the idle
  timer only, and the armed shape still needs a retry on a test device
  ([docs/BACKLOG.md](docs/BACKLOG.md)).
- **Every page that failed on a real router reads its answer.** On a KN-1811 on 5.1.10,
  clients, DHCP leases (`expires: infinity` included) with device names from the hotspot,
  ARP and lease names, Wi-Fi stations, mesh members and associations, IPv4 and IPv6 routes,
  connection policies, active connections, UPnP redirects, router users, services, schedules,
  KeenDNS (which has no `status` there), storage, USB and the VPN servers failed on the
  shapes the simulator had invented: an object around a list (`host`, `lease`, `station`,
  `route6`), maps keyed by name, numbers sent as text. The decoders accept those shapes and
  the earlier ones, report failures with their field, and the planners, read-backs and
  pickers that read the same answers (adding a static lease, client actions on the Web and
  over MCP, scheduled policy switches and their eligibility check, the VPN server account
  list, the firewall rule and Wi-Fi schedule pickers, the telemetry client and lease
  metrics) follow.
- **The Domain lists tab and Add route were hidden on a real router.** A KN-1811 on 5.1.10
  keeps its domain lists (`object-group fqdn`) as a map keyed by the list's name, and the DNS
  page read it as rows that carry a `name`, so it listed no list and offered no Add route
  whatever the router held. Domain lists, static records and routes are now decoded by their
  own readers: every list is shown with its description, included and excluded domains, and
  a row kcc cannot decode shows an unread notice on its own tab instead of being skipped
  without a word.
- **The VPN servers read works on 5.1.10.** The router answers the single `show rc` tree
  kcc asked for with HTTP 500 when two of its nodes are absent; kcc now reads each node of
  the VPN, SSTP, OpenConnect and WireGuard servers, `crypto` and the services on its own
  (a node the router lacks reads as not configured), masks every node with the secret mask
  before it decodes any field, and decodes only the fields it lists. The DNS settings read
  takes each root on its own the same way.
- **`kcc info` names the model once.** It printed `Ultra (KN-1811) (KN-1811)`.
- **The log page and the Entware setup watcher read the router's real log records.** `show
  log` is asked once (`once: true`) instead of starting a stream that never ended, and a
  record's time (`timestamp` in the syslog form) and process (`ident`) are read, so the
  watcher recognizes the installer's lines and the page shows time, level, process and
  message.
- **Components work through `components list`.** The router answers `show components list`
  and `show components pending` with not found; kcc reads the list that `components list`
  continues over several answers (installed version, offered version, queue, group) and the
  staged set from `components preview`, whose `size` the router sends as a number
  (the page showed that it could not read it). The Components page shows the list.
- **The poller no longer warns every round** for `show interface bands` on a router that
  refuses it: capability detection already knows the resource is absent, so the poller
  doesn't ask. Failures of anything detection hasn't found absent still warn.
- **Management detection, the dashboard's client count and new-device alerts read the real
  hotspot answer.** Management detection ignored the hotspot rows, the dashboard counted
  the answer's one object as one client, and Telegram's new-device alerts never fired
  because the rows did not decode; they now start firing, with the first list taken as the
  baseline.
- **The UPnP table shows ports and addresses.** The router names the public port `port`
  and the internal address and port `to-address` and `to-port`; the table had read other
  names and showed empty cells.
- **Diagnostics tools and background commands follow the 5.1 protocol.** Ping and traceroute
  continue by `GET` on the same path in the same session, with no process id; kcc follows
  that form, shows each output line as it arrives, and Stop signs the session out.
- **DNS server changes on KeeneticOS 5.1.10 are read back where the router keeps them.** A
  DNS-over-HTTPS or DNS-over-TLS add was verified against a resource of `show dns-proxy` that
  5.1.10 does not have, so a router that applied the change was reported as not applied. The
  router keeps encrypted upstreams as rows of its configuration, so the read-backs now read
  `show rc dns-proxy`, and a plain server's add and removal are verified by its own row of
  `show rc ip name-server`. A row of the same server with an interface, server name, hash or
  domain the request did not name counts as another setting. An add without a port (DNS over
  TLS) or a format (DNS over HTTPS) now names the router's default in the command and the
  read-back, so a row with another port or format no longer passes for an add the router
  ignored. The DNS Servers tab listed only plain servers; it now also lists the DNS-over-TLS
  and DNS-over-HTTPS servers of the configuration. The VPN server changes were checked and
  send no empty arguments, so they are unchanged.
- **The Wi-Fi country code and the schedule description are read where 5.1.10 keeps them.**
  The Wi-Fi radios table showed an empty country code because 5.1.10 reports it only in
  `show rc interface`, not in `show interface`; the code of the configuration is shown, and
  the one older firmware reports in `show interface` still reads when the configuration has
  none. The schedules table showed an empty description because `show schedule` has none on
  5.1.10; it is read from `show rc schedule`, and a description inside `show schedule` still
  reads. Both reads fail with an error when the configuration cannot be read and treat a
  missing node as empty.


- **The Podman example configuration admits its router.** `deploy/podman/kcc.toml.example`
  had no `[outbound]` table, so its empty `allowed_networks` refused the example router;
  it now lists `192.168.1.0/24`, the network of that router.
- **Release images keep their HEALTHCHECK.** The 1.0.0 image was first pushed in the
  OCI format, which has no field for the HEALTHCHECK, so it had none. On 2026-11-25
  it was republished with the HEALTHCHECK and the same layers, as the Docker manifest
  list `sha256:31379956ba338c6ae90fcda8baade912cb2f00600044cb783ee6551758df07b4`
  under the tags `1.0.0` and `latest`. The first 1.0.0 index
  `sha256:c726f9a6381365fa7b18ad0d8fc3295be2c27c9c6b5d1439c89b0aad54c3ef7e` stays
  available by digest for anyone who pinned it. Images are now pushed in the Docker
  v2 schema 2 format, and CI fails when the exported image lacks the HEALTHCHECK.
  `deploy/podman/run.sh` now sets the health check itself, and the Quadlet unit
  already set its own.
- **`run.sh` gives kcc 100 seconds to stop.** It now passes `--stop-timeout 100`, like the
  Quadlet unit. Podman's default of 10 seconds could kill kcc during its graceful
  shutdown.
- **Firewall access lists on KeeneticOS 5.1.10.** The router keeps a rule's disabled
  state and description as lines under the rule (`permit disable`, `permit description
  ...`), closes a list with `auto-delete`, and answers `show rc access-list` as one flat
  list of rule rows. kcc read each property line as a rule of its own, so the Firewall
  page listed extra rows, showed disabled rules as enabled and no descriptions, and its
  row actions could name the wrong rule; the CLI and MCP read-backs could not read the
  rows at all. Each rule is now one row with its state and description, every row action
  names the rule's position (the number `rule <index>` takes), and a property change is
  verified on the rule it was made on. A list holding a line kcc does not recognise is
  shown read-only, and the Web UI refuses changes to it before anything is sent, because
  kcc cannot tell whether the router counts that line among the rules.
- **Enabling a VPN connection and the WireGuard peers work on a real router.** On a
  KN-1811 on 5.1.10, every VPN connection change (enable, disable, delete, peer edits)
  failed before it was sent: the bridge membership read refused a bridge's single
  `inherit` member, which that firmware gives as one object instead of a list. Bridge
  members now read as an object or a list; anything else still fails with its field. The
  peers of WireGuard connections were never shown because that firmware reports them
  under `wireguard.peer[]` in `show interface` and `show rc interface`: the Web peers page,
  `kcc_vpn_clients_read` and `kcc vpn list` now list each peer with its comment and
  description, state, endpoint, allowed addresses, keepalive, last handshake and traffic
  (new keys only). Private and preshared keys are never shown as values (the CLI says present or absent, MCP `<redacted>`; except to a role holding `RevealSecrets`, see Added). A preset that regenerates a WireGuard key also finds the new public key where
  5.1.10 reports it.

  WireGuard public keys are shown whole. The peers table and the "This router" panel of the
  Web UI, `kcc_vpn_clients_read`, `kcc vpn list` and the interface reads list the router's
  own key and each peer's key in full, because a public key is not a secret and the other
  end of the tunnel needs it; private and preshared keys stay hidden (the CLI says present or absent, MCP `<redacted>`; a
  role holding `RevealSecrets` can reveal them, see Added). A
  peer is addressed by its whole key: a change finds the peer on the router again and
  refuses a key the router does not list, before anything is sent. `peers` of
  `kcc_vpn_clients_read` and `kcc vpn list` is an object keyed by the whole public key,
  as it was on firmware that reports peers in the older flat shape. A real 5.1.10 router's
  answers never held peers before this change.

  A peer's edit dialog shows the peer's current allowed addresses, the list the table
  shows, and submitting it makes them equal the edited list: an address you add is added,
  an address you delete is removed, and an unchanged list sends nothing. Dropping an
  address is a plain change like removing a route: it needs the Write permission, asks for no
  router ID, and the dialog's Apply is its confirmation. kcc can remove an IPv4 allowed
  address; an address the router reports in another form (IPv6, or a mask with gaps) has to
  stay in the list, and dropping it is refused before anything is sent. A list with no
  address is refused under the field too, instead of removing every address: the peer's
  Remove action removes the peer. An endpoint left as the dialog shows it is not sent, so a
  peer whose endpoint the router keeps as a host name is edited like any other; a changed
  endpoint has to be an IP address and a port, as the catalog's grammar takes it, and a host
  name is refused under the field before anything is sent.

  A WireGuard peer change is reported done only when the router's own rows show it. A peer
  creation, an endpoint, an allowed address (added or removed) and a keepalive are read back
  from the peer's row in `show rc interface`, found by the peer's whole public key, not from
  the running-configuration text: a real router writes a named peer as `wireguard peer <key>
  !<name>` and an endpoint as the one token `<host>:<port>`, so the text check reported a
  removal that did not happen as done for the peers that have a name, and an edit that the
  router applied as failed. A removed address must leave the peer's row listed without it;
  an unreadable row, or a router that lists no row for the peer, is a failed read-back. A
  preshared key typed in the peer dialog is written with the edit; where the change would
  first ask for a confirmation (a router kcc cannot tell its own connection on, or a tunnel
  that carries it), which would send the other values again and never the key, the dialog
  refuses the key under its field instead of dropping it behind a success. A peer's preshared
  key, typed in the dialog or imported from a `.conf` file, is read back from the same row,
  which has to report a key as set (its value is never read or compared); a real router has
  no flat `peers` answer in `show interface` to read it from. A peer key that
  `show rc interface` lists twice is refused as ambiguous before anything is sent. The
  secret-name rule keeps one exception, the member named exactly `public-key`; `public_key`
  and other spellings are secret-named like any `*_key` name.

- **Static routes and port forwards are listed on a 5.1.10 router.** The Routing page showed
  no static route and the Port forwarding page no rule, whatever the router held, because
  both read the line as `command` words that the rows of a 5.1.10 router do not have: they
  name their members (`network` and `mask` or `host`, `gateway`, `interface`, `protocol`,
  `port`, `to-host`, `to-port`, `comment`, `disable`, and the flag row `ip nat sstp`). The
  Routing page now lists the routes the router is configured with (`show rc ip route`, not
  its routing table), the rules show their note and whether they are switched off, the
  Routing page shows each route's note, and a row of a shape kcc does not read fails the
  page with the path of the member instead of dropping the row. Removing a route, a port
  forward or a translated interface that the router does not list is refused before anything
  is sent (a 404 on the Web UI, exit code 4 on the command line, `validation_failed` over
  MCP); a stale Remove no longer answers 200 with a notice. `kcc nat forwards` and
  `kcc_nat_read` show the named members next to `command`.

- **A static lease can be added on a pool bound by name, and the DNS rebind protection and
  Wi-Fi channel numbers can be changed on 5.1.** A static lease could not be added or saved
  on a router whose DHCP pool binds its interface by the interface's name (an alias), as 2
  of the 4 pools of a real KN-1811 on 5.1.10 do: the planner looked the name up among the
  interface ids and refused every lease as outside its pool. It now places the pool by id
  or by name, still refuses a lease outside it, and fails with the unreadable-answer error
  (the command and the path, never a name) when a pool binds a name that no single interface
  answers to. The DNS rebind protection could not be changed, because the planner sent a
  `mode` argument that the 5.1 catalog's `dns-proxy rebind-protect` does not have and the
  catalog refused every change before it was sent. It now sends the `auto` or `strict`
  keyword, or `no`, and reads the change back from the `rebind-protect` member the router
  keeps; `kcc dns rebind-protect` and the MCP `rebind_protect` write take `off` as well. A
  Wi-Fi channel number could not be set, only `auto`, because the catalog's value table lists
  the word `number` next to `auto` and its validator took both as words; the channel is now
  `auto` or a whole number from 1, and the word `number` is refused.

- **`kcc interfaces list` and `kcc interfaces show` no longer print secret-named members.**
  The generic interface read (the Web interface pages, the command line and
  `kcc_interfaces_read`) kept every member of the router's `show interface` answer, including
  any member whose name is a secret (`private-key`, `preshared-key`, `psk`, `secret`,
  `token`, `obfs-key` and the other names kcc masks), however deep, which a real 5.1.10
  router reports under `wireguard`. A secret-named member now holds `<redacted>` (a role
  holding `RevealSecrets` gets a WireGuard connection's private key and its peers'
  preshared keys there, see Added). A
  WireGuard public key (the `public-key` member) is not a secret and stays whole when it
  is a string; a `public-key` member of any other kind (an object, a list, a number) holds
  `<redacted>`. Only values change: no member is added or removed.
- **A static route is removed by one whole row, in both families.** `kcc routes remove` and
  the MCP route removal accepted a key that named only some of a route's members, sent a
  line that named no row (`no ip route <network> <mask> <interface>`) or the broad line of
  a network, and reported success from the absence of that line while the route was still
  configured, or removed every route of the network. The request is now resolved to the one
  configured route that has every member it names (the members it leaves unnamed are taken
  from that row), and the line sent is that row's whole key, read back by its absence. A
  key that names no configured route stays refused (`RouteAbsent`); a key that names more
  than one is refused before anything is sent (`RouteAmbiguous`: exit code 4 on the command
  line, `validation_failed` over MCP, a 404-class refusal on the Web, which always names a
  whole row). A removal the router acknowledges and does not apply is reported as not
  applied (exit code 6).
- **`redact_clients_in_mcp` covers the device name a client announces.** A real KN-1811 on
  5.1.10 gives a host that announces itself over SSDP an `ssdp` member (`name`,
  `manufacturer`, `model`, `model-desc`, `model-numb`, `type`), which `kcc_clients_read`
  returns with the client's other members. Its `name` can identify a person's device and was
  returned as the router reports it with the setting on; it is now a client pseudonym like
  the client's own name, and the other members of `ssdp` are unchanged. The Clients page
  does not show the member (it has no detail view; listed in `docs/BACKLOG.md`).
- **Configuration redaction hides more credentials.** The redaction registry did not
  know the DECT base PIN (`nvox dect base pin`) or the passwords of a SIP profile
  (`nvox sip`), a dynamic DNS profile, NextDNS (`nextdns authenticate`), a hotspot login
  (`interface chilli login`) and the cabinet (`kabinet password`), so each stayed readable in
  every redacted copy of a configuration and migration plan. Each is now
  `<redacted>`, and so are the PIN that follows the password of `nextdns authenticate`,
  `nextdns authtoken`, the SIM and WPS peer PINs of an interface and the mesh Wi-Fi keys
  (`mws wlan ... wpa psk`, `wpa eap radius secret`, `wep key`, `ft iapp key`). A test over
  every catalog command with a credential argument, typed as a password or named like one
  (a sort key, a dial key, a WireGuard public key and a NextDNS profile number excepted),
  keeps the registry equal to the catalog. A configuration answer that arrives as an array of
  lines is redacted as one text, so a line that is secret only inside its block is hidden too,
  and a bare `Authorization` or `Cookie` header inside a JSON log record no longer cuts the
  record into invalid JSON.
- **Removing a port forward never removes a forward it can see.** The removal sends the forward's
  words as one `no ip static` line, and a router may take every forward that line begins:
  the simulator does, whether NDMS does is not known. Removing `tcp ISP 8080 192.0.2.5`
  therefore also removed the same forward with the translated port 80, and kcc reported it
  done. The Web UI, `kcc nat remove-forward` and `kcc_nat_write` now refuse a removal when
  another listed forward's words extend the target's, or two rows carry them, before anything
  is sent (command line exit 4, MCP `validation_failed`, a Web message that says why); remove the
  longer forward first.
  After a removal kcc reads the forwards again and reports it failed when a forward it did
  not name is gone. Such a forward is not put back (a route removal restores its routes);
  the follow-up is in `docs/BACKLOG.md`. A forward another client adds between kcc's read
  and its send is not covered: an unseen row cannot be compared.

- **The manual's `Hex` placeholder was a keyword with the literal value `Hex`.** The catalog
  checked `ndns book-name <name> <domain> <transfer-code>` against the word `Hex`, so no real
  code validated. The transfer code is now a value of 1 to 128 hexadecimal digits and a secret
  path (redacted in the configuration text, never in an audit entry); the other arguments the
  manuals mark `Hex` (`interface rf e2p set`, `nvox call-history delete-call`) keep the word, as
  before. The command grammar expansion accepts a parenthesised leading word for `ndns
  book-name` only.

### Upgrade notes

- **To go back to 1.0.0, remove router names first.** 1.0.0 refuses the `label` key, in
  `kcc.toml` and in a router saved with a name, and doesn't start. Delete the `label` lines
  from `kcc.toml`, then clear the Name field of each router on the Web or run
  `kcc router edit <id> --clear-label`. A router without a name is read by 1.0.0 as before
  ([docs/CONFIG.md](docs/CONFIG.md#routers)).
- **Output gains keys.** CLI `--json` and MCP results of the reads above only add keys;
  nothing is removed or renamed, and metric names and labels are unchanged, with one
  exception: `kcc interfaces list|show` and `kcc_interfaces_read` hold `<redacted>` in a
  secret-named member (values are replaced, no key is removed), except the WireGuard keys
  a role holding `RevealSecrets` is given.

## [1.0.0] - 2026-11-25

### Added

The first release contains:

- **RCI client** with ndw2, ndw4 and HTTP digest sign-in, an outbound policy with DNS
  pinning and no redirects, certificate verification or public-key pinning, and
  firmware, model and capability detection.
- **Command catalogs** for KeeneticOS 4.3, 5.0 and 5.1 generated from the official
  manuals, with validation of every request and CLI line before it is sent.
- **Web UI**: fleet dashboard with live status and traffic, clients, DHCP, segments,
  interfaces, internet connections, Wi-Fi, mesh, static routes, routing table,
  connection policies, NAT, firewall, DNS, VPN clients and servers, system pages
  (general, router users, services, components, storage, schedules, KeenDNS, log,
  diagnostics), configuration and backups with diff and raw restore, presets and
  settings copy, a nine-step migration wizard, a command explorer with RCI and CLI
  consoles, and administration of users, roles, API keys, the audit log and the
  server. Six languages and light and dark themes.
- **MCP server** over Streamable HTTP with API keys and over stdio: 72 tools in ten
  toolsets, role and router-scope checks, destructive-operation gates, secret
  redaction and optional client pseudonymization.
- **CLI** covering router profiles, reads and writes of every domain, raw validated
  RCI, configuration state and saving, backups, presets, settings copy, migration,
  users, API keys, the audit log, TLS certificates and health checks.
- **Change workflow**: per-router lease, automatic encrypted backup, conflict check,
  read-back verification, hash-chained audit log with a cross-process append lock, and
  the router's fail-safe timer around risky changes.
- **Migration and presets**: classification rules, mapping, realm-bound password
  handling, management-phase reconnect, fail-safe apply with rollback, Merge and
  Mirror presets, and WireGuard key regeneration.
- **Monitoring**: a Prometheus exporter, Grafana dashboard and alert rules, and router
  log forwarding to Loki, Elasticsearch, OpenSearch and stdout.
- **Security**: encrypted state, Argon2id account and API-key hashes, CSRF and
  session hardening, and a privilege floor that refuses root.
- **Packaging**: static release archives for Linux, macOS and Windows with
  `SHA256SUMS`, and a distroless OCI image with a rootless Podman deployment and a
  traced seccomp profile.
- **Documentation**: user guide, configuration reference, migration, security,
  privacy and architecture documents, with executable checks.

- **API key expiry**: a key may expire, chosen on the Web keys page (7, 30 or 90 days or
  1 year) or with `kcc apikey create --expires-in <duration>`; after it MCP requests
  with the key get HTTP 401. `api_keys.json` records it as `expires_at` (files without it
  still load), `kcc apikey list` shows it (`--json`: `expires_at`, `expired`), and the
  CLI now refuses key names the Web refuses (1 to 64 of `a-z0-9._-`), exit code 4.

- **Entware planners and the Entware drive guard** (library): plans for the `opkg`
  settings (chroot, timezone, init script, DNS override, removal) and for `media
  initialize ext4`, each read back from the router. Ejecting the drive Entware runs from
  (`opkg disk`) is refused on the Web, in the CLI (exit code 10) and over MCP
  (`conflict`) until acknowledged; nothing changes for routers without Entware.
- **Guided Entware setup job** (library): one Destructive write job that installs the
  missing `opkg` and `ext` components by a rebooting component commit, sends `opkg disk
  <drive> <installer>` once with an installer from the closed table, proves the install
  from the router log lines of this attempt and a read-back of `opkg disk`, and ends with
  the configuration unsaved for an explicit save.
- **MCP toolset `entware`** (off by default, not safety-reducing): `kcc_entware_read`
  (`status`, `settings`, `drives`) and `kcc_entware_write` (`setup` as a job with the
  installer chosen only by `arch`, `chroot`, `timezone`, `initrc`, `dns_override` inside
  the recovery bracket, `remove`); `kcc_storage_write` gains `initialize` and the input
  `acknowledge_entware_drive` for `eject` and `initialize` of the Entware drive.
- **MCP toolset `entware-ssh`** (off by default, safety-reducing): `kcc_entware_packages`
  (`list`, `upgradable`, `update`, `install`, `remove`, `upgrade`) and
  `kcc_entware_services` (`list`, `status`, `start`, `stop`, `restart`, `log`) over the
  enrolled router's pinned SSH session; every operation, reads included, needs
  `Destructive`, `allow_destructive` and `confirm: true`, mutations run as jobs, results
  are parsed values without control characters, paged with `cursor`; no enrolment tool.

- **Entware SSH enrolment** (library): a probe shows the router's Entware host key with
  a single-use five-minute ticket; a bootstrap with the confirmed fingerprint and the
  Entware root password (used once, never stored) pins the key and installs kcc's own
  key; a changed host key is re-pinned the same way; revoke removes kcc's key from the
  router, disable forgets it locally. Every step needs `Destructive`; the steps that
  contact the router refuse while `opkg chroot` is on, after the router URL host changed
  and over MCP; each is audited as `entware.ssh.*` with public fingerprints only.
- **CLI `kcc entware` and `kcc storage initialize`**: `kcc entware status`, `setup
  --drive <disk-arg|internal> [--arch aarch64|mipsel|mips]` (a job with progress that
  ends unsaved), `set chroot|timezone|initrc|dns-override`, and `remove`; `kcc storage
  initialize <media>` waits for the ext4 partition. `setup`, `remove`, `set initrc` and
  `initialize` need `--confirm-destructive <router-id>`, `set dns-override` needs `--yes`
  and runs under the fail-safe timer, and ejecting or initializing the Entware drive needs
  `--entware-ok` (else exit code 10). An invalid `--drive` is refused with exit code 4
  before any router request.
- **CLI: Entware SSH enrolment, packages and services**: `kcc entware ssh
  enable [--port N]|disable|probe|bootstrap|repin|revoke`, `kcc entware packages
  list|upgradable|update|install|remove|upgrade` and `kcc entware services
  list|status|start|stop|restart|log [--lines N]`, all with `--json`. Every command needs
  `Destructive` and `--confirm-destructive <router-id>`, reads included (exit code 10
  before any router or SSH contact). The probe prints the host key fingerprint and a
  single-use ticket; `bootstrap --ticket <t> --fingerprint <SHA256:...>` in a second
  invocation reads the Entware root password from `--password-file`, `KCC_PASSWORD` or a
  hidden prompt, never from the command line. A new bootstrap or re-pin of an enrolled
  router prints that the local key is replaced first and needs `--yes`. Invalid package
  or service names, tickets and fingerprints exit with code 4 before any contact; a busy
  router or a read that does not answer in 25 s exits with code 5. Router-reported text
  is printed without control characters. `kcc router remove` warns while kcc's SSH key
  line is still authorized on the router.
- **Web: the Entware page and the drive warnings**: System > Entware shows whether the
  router can run Entware (and why not), its components, architecture, `opkg` settings and
  drives; it turns chroot on or off (warning that SSH management stops), sets the time
  zone and the startup script, turns DNS override on or off inside the fail-safe timer
  (with the household DNS warning), removes Entware, and runs the guided setup as a job
  that ends by offering Save, never saving itself. The storage page offers Prepare for
  Entware (`media initialize ext4`) and asks a second time before it ejects or
  initializes the drive Entware runs from. The Web setup form no longer pre-selects
  internal storage (or any drive): the user picks one, and a setup without a drive is
  refused before anything reaches the router.
- **Entware package and service operations** (library): list, upgradable, update,
  install, remove and upgrade packages, and list, check, start, stop and restart services
  over the pinned key-only SSH session, each needing `Destructive`; mutations hold the
  router write lease (or run as a write job), name only packages and services the same
  session listed, and are read back (installed listing, rc.func `check`). A service's log
  is its process's router log records, masked without `RevealSecrets`. Results are parsed
  values; the audit records the output's byte count and SHA-256, never the output.
- **Web: Entware SSH enrolment, packages and services**: the Entware page gains an SSH
  access section, shown only to a role with `Destructive` on the router (any other role
  gets 403 before anything reaches the router). It switches SSH management and its port,
  enrols in two steps (Check router identity shows the host key fingerprint and how to
  check it out of band; the fingerprint is then confirmed with the Entware root password,
  used once and never shown, stored or logged), re-pins, revokes and forgets; enrolling
  an Active router again needs an extra confirmation, because it is Pending until it
  succeeds. Once Active, Packages (installed, upgradable, update, install, remove,
  upgrade) and Services (list, status, start, stop, restart, log) appear: changes run as
  jobs read back on the router, reads answer that the router is busy after 25 seconds,
  and every action asks for the router name. The router removal dialog warns while the
  router still authorizes kcc's SSH key line.

- **MCP connections and clients**: Administration > MCP gains a Connections tab
  (`ManageMcp`) listing the grants of kcc sign-in by account and client and the registered
  clients with the places taken out of 50; it revokes one grant or every grant of an
  account, deletes a client together with its grants and pre-registers a client under the
  dynamic registration rules and limit. The CLI gains `kcc mcp settings show` (values and
  sources, `--json`), `kcc mcp connections list|revoke|revoke-account` and `kcc mcp
  clients list|delete` (`--confirm-destructive <id>`; exit 10, 4 or 2 on refusal). A
  change reaches a running server at the next MCP call; audited as `web.mcp_grant_revoke`,
  `web.mcp_client_delete`, `web.mcp_client_register`, `cli.mcp_grant_revoke` and
  `cli.mcp_client_delete`, ids only.

- **MCP error code `router_mode_unknown`**: a management change is refused, with nothing
  sent, when the router reports neither a system mode kcc knows nor a `fail-safe`
  timer in `show last-change`. Every surface now picks the recovery mechanism with the same
  rule, so a router that reports no system mode (KeeneticOS 4.3 and 5.0) is protected
  by the fail-safe timer on the CLI and MCP too, instead of a scheduled reboot.

- **MCP error code `management_not_sent_fail_safe_armed`**: the router refused the
  recovery arm of a management change and then refused its disarm, so nothing else was
  sent but the timer may be armed. Such a failure used to read as
  `management_outcome_unknown_fail_safe_armed`. A refused arm whose disarm was accepted
  keeps the original error code and adds a `message` saying nothing was applied and the
  timer is off. MCP management changes now run through the same bracket as the other
  surfaces, and the timer kcc arms around a management change is authorized by the
  change's own permission (`Write` or `RawRci`) instead of `Destructive`; raw management
  changes still need `[mcp] allow_destructive = true` and `confirm: true`.

- **Migration failure name `ArmUnconfirmed`**: a migration or preset run whose recovery
  arm could not be confirmed and whose cleanup was refused reports this name (Web run
  state) and the MCP code `management_not_sent_fail_safe_armed`: nothing was sent, but
  the timer may be armed. A run that fails after arming now disarms the timer
  or reports `FinishFailed` (MCP `management_outcome_unknown_fail_safe_armed`), and a
  component install ends with `ReplanRequired` and no timer armed.

- **MCP error code `migration_rollback_restarting`**: `kcc_migration_finish` answers a
  scheduled-reboot rollback that the router accepted before it stopped answering with
  this code (it used to be `router_unreachable`) and closes the migration, so a retry
  cannot reboot the router again. The Web wizard and the preset page close the run the
  same way.

- **MCP error code `management_saved_fail_safe_armed`**: the configuration was saved but
  the recovery timer could not be disarmed, so the router may restart with the saved
  configuration, which includes the change. Such a failure used to read as
  `management_applied_fail_safe_armed` (bracketed changes) or
  `management_outcome_unknown_fail_safe_armed` (migration finish).

- **Every router credential the CLI takes is sealed**: `kcc router add` and
  `kcc router edit` read `--password-file` as input only and seal the password into
  `<state>/router-credentials/<id>.sealed` (the file can be deleted afterwards); new
  options `--auth <auto|ndw2|ndw4|token|digest>`, `--token-file` (sealed into
  `<id>.token.sealed`, accepted only with `--auth token`), `--read-login` with
  `--read-password-file` (sealed into `<id>.read.sealed`), and on edit `--new-token`,
  `--new-read-password` and `--clear-read-login`. Changing a router's URL, login or TLS
  pin needs the password or token again and clears the read-only login unless it is
  given again, on the CLI and in the Web UI. A migration that changes the management
  password of a Web UI or CLI router seals it instead of writing the profile's external
  file. Router add/edit audit entries list the credential kinds that changed
  (`"credentials": ["password", "token", "read"]`), never values. A state router that
  still names an external password file is warned about once per CLI run and at
  `kcc serve` startup.

- **The Web UI router form sets every credential kind**: a sign-in mode select (`auto`,
  `ndw2`, `ndw4`, `digest`, `token`), an API token field shown only for mode `token`, and
  an optional read-only polling login and password with "Remove read-only login" on
  edit. Each secret is sealed into `<id>.sealed`, `<id>.token.sealed` or
  `<id>.read.sealed`, never shown again (the form only notes that one is stored), and
  follows the CLI's rule: a new address, login or TLS pin, or a switch between password
  and token sign-in, needs the new primary credential. The `router.profile_create`,
  `router.profile_update` and `router.profile_delete` audit entries name the credential
  kinds in `"credentials"` instead of the former `credentials_changed` flag.

- **One message per migration failure**: the CLI, the Web UI, MCP and the engine report
  each migration failure with the same sentence. `ReplanRequired` asks to review the plan
  again everywhere (the preset page used to show the drift text), and the MCP migration
  finish reports a failed disarm by what it left (`management_applied_fail_safe_armed`
  or `management_saved_fail_safe_armed`) instead of always
  `management_outcome_unknown_fail_safe_armed`.

- **Permissions `manage_notifications` and `manage_schedules`**: two new custom-role
  permissions (checkboxes on the Roles page, route families `/ui/admin/notifications` and
  `/ui/admin/scheduled`); only the built-in `admin` holds them. `roles.json` keeps schema 1,
  so an older binary refuses a custom role that names either permission.

- **Notification settings and the sealed Telegram bot token**: `kcc.toml` gains
  `[notify.telegram]` with `api_url` (default `https://api.telegram.org`; `https`, or
  `http` only to a loopback host, no credentials, query or fragment, never a cloud
  metadata, unspecified, multicast or broadcast address) and `ca_file`. The state
  directory gains `notify.json` (on/off, language, client details, events, up to 10
  chats), `notify_state.json` (written by kcc only) and the bot token, sealed under
  `notify:telegram` in `notify/telegram.token.sealed`.
- **Web UI: Administration > Notifications** (`/ui/admin/notifications`,
  `ManageNotifications`): the notifier's status, the Bot API address from `kcc.toml`
  (read-only), a write-only bot token field with a confirmed removal, the on/off switch,
  message language, client-detail switch and events, the chats, and a test message
  showing "sent" or the failure class. New audit actions `web.notify_settings`,
  `web.notify_token` (`credential_changed` or `credential_cleared`),
  `web.notify_chat_add`, `web.notify_chat_remove` (label only) and `web.notify_test`
  (`success` or `failed`). The administration tab bar gains a Notifications tab for roles
  holding the permission.
- **CLI: `kcc notify`** (`ManageNotifications` for the `[cli] role`): `show` (`--json`
  without the token), `enable`, `disable`, `events <list|default>`,
  `locale <tag|default>`, `client-details on|off`, `token [--file <path>]` (else
  `--password-file`, `KCC_PASSWORD` or a hidden prompt; never an argument value),
  `token --clear`, `chat add <id> --label <text> [--thread <n>] [--silent]`,
  `chat remove <id>` and `test [--chat <id>]`, which sends one message from the command
  and exits 6 naming the failure class. New audit actions `cli.notify_settings`,
  `cli.notify_token`, `cli.notify_chat_add`, `cli.notify_chat_remove` and
  `cli.notify_test`, with the Web page's parameters.
- **Scheduled-action store and run ledger**: `schedules.json` holds weekly scheduled
  actions (client policy switch, preset apply, backup, reboot) with their owner, at most
  64 per router and 256 in total; `schedule_runs.json` records each run before it starts,
  so a slot runs at most once, and keeps the last 20 runs per schedule. New `kcc.toml`
  table `[schedules]` with `default_timezone` (default `"UTC"`).
- **Telegram delivery (library only)**: `kcc-telemetry` gains a Bot API client that sends
  plain-text `sendMessage` requests only (no proxy, no redirects, metadata and other
  never-admitted addresses refused by its resolver, the token never logged) and a
  delivery outbox with storm control: 30 s merge window, 1 message/s and 20/min per chat,
  256 waiting lines per chat, `retry_after` on 429, backoff from 5 s to 5 min, lines older
  than 1 h dropped, a refused token or chat recorded in `notify_state.json`. New
  self-metrics `kcc_notify_messages_total{result}` and `kcc_notify_dropped_total{reason}`.
- **Telegram notifications in `kcc serve`**: the server sends, per selected event, a
  router offline (two failed polls in a row; one message with the time of the first
  failure) and back online (with the outage length), a refused router login (once per
  streak), a failed change (router, action, actor, and whether the fail-safe timer is
  still armed; scheduled runs report their own), an account lockout (once per lockout
  window), an audit log repair or a stopped audit writer, new router firmware (once per
  router and version, recorded in `notify_state.json`), a failed job, and new unregistered
  devices (off by default; at most one message per router per 5 minutes, named by
  pseudonym unless client details are on, never by IP address). Messages are rendered in
  the chosen language (else `[web] default_locale`), times in `[schedules]
  default_timezone`, and every line starts with `[kcc]`. A restart or fail-safe rollback
  kcc sends mutes that router's offline and online messages for 15 minutes. Settings and
  token changes made on the Web page or with the CLI apply to a running server within
  its state watch. While a router event is selected, every router is polled around the
  clock. Only `kcc serve` sends; entries other processes append to the audit log are not
  notified. The test message of the Web page now goes through the running notifier.
- **Scheduled actions run in `kcc serve`**: the server keeps the active schedules of
  `schedules.json` (an edit made elsewhere applies within its state watch) and runs each
  weekly slot at most once: a slot up to 2 minutes late still runs; later ones are
  skipped as `late` in one ledger step with one message naming how many were missed;
  a wall clock stepped back never repeats a slot. Runs of one router go one after the
  other. Each run acts as audit actor `system`/`schedule:<id>` with its owner's
  authority at run time: a missing, disabled or out-of-scope owner pauses the schedule
  `owner_unavailable`, a role that lost a permission of the action pauses it
  `forbidden`, a removed router pauses its schedules `router_removed` (at start and on
  every profile change). A busy router is tried again every minute until 10 minutes
  after the slot, then the run is skipped `router_busy`. A policy switch changes one
  registered client's host line and is never saved (a router restart undoes it); a
  backup stores the startup configuration as `scheduled-<id>`; a reboot mutes the
  router's offline and online messages for 15 minutes and succeeds only when the router
  answers again within 15 minutes with a fresh uptime (`did_not_come_back` otherwise).
  Policy, backup and reboot run as jobs `scheduled.policy_switch`, `scheduled.backup`
  and `scheduled.reboot`. A run
  left started by a previous server is marked `interrupted`, reported once and never
  run again. New audit actions `schedule.run` (target the action, params `owner`,
  `slot`, `requested_by`, `job`; outcome `success`, `failed` or `skipped`) and
  `schedule.pause` (params `owner`, `reason`). New notification lines for the scheduled
  events. On a stop the scheduler admits no further run before the jobs are drained;
  the server waits at most 10 s for a run in progress.
- **Scheduled preset applies**: a preset schedule applies its stored preset in Merge
  mode, planned again at every run against a fresh inventory with the owner's role
  narrowed to the router and the preset's source router (an owner without `Read` and
  `Migrate` on the source router pauses the schedule `forbidden`). A plan that needs
  input, has a management-phase line or sets a WireGuard private key, an unacknowledged
  documentation-based firmware line, older firmware or a missing preset skip the run
  (`not_ready`, `management_lines`, `wireguard_key`, `documentation_tier`, `firmware`,
  `preset_unavailable`). The run takes the router's lease before the applier's migration
  job starts, keeps a verified apply unsaved (the fail-safe timer is stopped; the run
  records `unsaved` and the `show last-change` checksum) and rolls a failed one back
  (`preset_rolled_back`). When the rollback or the keep-unsaved step fails, it keeps the
  lease until the fail-safe timer ran out, then reports `preset_restored` or
  `preset_state_unknown` from `show last-change`; a failed preparation is not rolled back
  (`preset_failed`, or `preset_failed_armed` when the timer may be armed, in which case it
  also keeps the lease until the timer's interval plus one second has passed; interactive
  applies are unchanged). Nothing is ever saved. New notification line for an applied preset and reasons for these codes.
  `docs/MIGRATION.md` "Scheduled presets".
- **CLI: `kcc scheduled`** (`ManageSchedules` for the `[cli] role`, plus the action's
  permissions on the router): `list`, `show <id>` (with the last runs), `add --router
  <id> --name <text> --days mon,... --at HH:MM [--tz <zone>]` with one of
  `--policy-switch --mac <mac> --policy <name>`, `--preset <id>
  [--ack-documentation-tier]`, `--backup` or `--reboot` (zone default
  `[schedules] default_timezone`), `edit <id>`, `pause <id>`, `resume <id>`,
  `delete <id>` and `run-now <id>`, all with `--json`. Add, edit, resume and run-now
  check the router first (refusal codes `forbidden`, `router`, `client_unknown`,
  `policy_unknown` and the preset codes, the same check the Web page uses); a policy
  switch or preset needs `--yes`, a reboot `--confirm-destructive <router-id>`. The CLI
  user becomes the owner (`cli:<user>`). `run-now` runs in the CLI process through the
  server's run path as the schedule's owner, records the run without a slot, audits
  `schedule.run` with `requested_by` `cli:<user>`, sends no Telegram message and ends a
  busy router at once (`router_busy`, exit 5). New audit actions `cli.schedule_add`,
  `cli.schedule_edit`, `cli.schedule_pause`, `cli.schedule_resume`,
  `cli.schedule_delete` (params `id`, `action`, `router`).
- **Fake router**: `show system` reports as `uptime` the seconds since the last
  simulated reboot once one happened.
- **Web UI: Administration > Scheduled actions** (`/ui/admin/scheduled`,
  `ManageSchedules`): the schedules the role sees with their state, next slot and last
  run; add and edit dialogs (router, days, hour, minute, IANA zone suggested from the
  bundled database and prefilled with `[schedules] default_timezone`, and the action: a
  registered client and a policy read from the router, a preset the role may apply with
  the documentation-tier acknowledgement, a backup, or a restart with the router's name
  typed); pause, resume, a confirmed delete and a confirmed run-now. Creating, editing and
  resuming ask the running scheduler first and make the clicker the owner. `kcc serve`
  attaches its scheduler when the Web UI is enabled: a run-now checks the clicker's
  permissions besides the owner's, runs in the background through the scheduler's run
  path (recorded with `requested_by` = `web:<user>`, audited as `schedule.run`, reported
  to Telegram), is never retried (a busy router ends it `Skipped router_busy`) and is
  waited for at shutdown within the scheduler's 10 s. New audit actions `web.schedule_create`,
  `web.schedule_update`, `web.schedule_pause`, `web.schedule_resume`,
  `web.schedule_delete` and `web.schedule_run_now` (params `schedule`, `action` kind and
  `router`; a refusal's outcome is its code). The administration tab bar gains a
  Scheduled actions tab for roles holding the permission, the router dashboard names the
  next scheduled action, and the configuration page names a scheduled change the router
  has not saved. `kcc_web::admin_scheduled::ScheduleControl` and
  `WebState::with_schedules` attach the scheduler.
- **Weekly slot times and the time zone database** (library): `kcc-app` computes the
  slots of a weekly schedule (days, hour and minute in an IANA zone) on the `jiff` crate's
  bundled time zone database; the system time zone and zoneinfo files are never read, so a
  slot falls at the same instant on every host. `jiff` is a new dependency (listed in
  `THIRD_PARTY_NOTICES.md`).
- **Audit entry broadcast and a distinct polling login failure** (library):
  `AuditLog::subscribe` hands out every entry the writer appends once it is durable, in
  chain order (the notifier reads it); the audit file format and hashes are unchanged. A
  refused polling login is reported as `PollError::Auth` instead of a reason text.
- **State files followed by the running server**: besides `api_keys.json` and
  `users.json`, the 2-second state watch now reloads the notifier (`notify.json`, the
  sealed bot token) and the scheduler (`schedules.json`).
- **Fake Telegram Bot API** (`kcc-testkit`): `FakeTelegram` serves `sendMessage` with
  scripted faults (429 with `retry_after`, 401, 403, chat not found, 500) and records
  requests without logging a token; `kcc-fake-sinks` serves one next to the fake Loki and
  Elasticsearch and prints a `telegram <url>` line.
- **Live Telegram suite**: `crates/kcc/tests/live_telegram.rs` (`#[ignore]`d) sends one
  message through the real Bot API with the owner's bot and chat. It needs
  `KCC_LIVE_TELEGRAM_TOKEN_FILE` and `KCC_LIVE_TELEGRAM_CHAT` and contacts no router, so
  it is exempt from `KCC_LIVE_TARGET_CONFIG` and `KCC_LIVE_ALLOW_SERIAL` (`AGENTS.md`,
  "Live env contract").
- **SSH address admission and a fake Entware SSH server** (library and test kit):
  `OutboundPolicy::admit_ssh(router, port)` resolves a router's host and keeps only
  addresses inside `allowed_networks` (loopback only when admitted; a host admitted only
  through `allowed_suffixes` gets none; metadata addresses never). `kcc-testkit` gains
  `entware_ssh::FakeEntwareSsh` (russh 0.65.4, `ring` backend, a new dependency): an
  ed25519 host key that can be replaced, password and `authorized_keys` sign-in, an
  `opkg` package database, init scripts that follow Entware's `rc.func`, counters and
  fault switches; `kcc-fake-router --entware-ssh-port <port>` serves one.
- **Entware status model** (library, read-only domain `entware`): `read_status` reports
  whether Entware can be installed (the `usb` and `storage` components, the `show version`
  architecture), the `opkg` and `ext` components, the `opkg` settings from `show rc`, the
  ext2/3/4 drives with their `opkg disk` argument (`<label>:/`, else `<uuid>:/`), the
  media that can be initialized as ext4, and whether the DNS filter engine is `opkg`. The
  fake router (`kcc-testkit`) gains the `opkg` settings and `dns-proxy filter engine`,
  available `opkg`/`ext` components and a media uuid and `initialize-supported` list.
- **Permission `manage_mcp`** (`ManageMcp`, thirteenth permission): guards the MCP
  settings and connections pages (`/ui/admin/mcp*`); only the built-in `admin` holds it.
  The role name `kcc-account` is reserved (a custom role with it is refused) and is always
  in the MCP RBAC configuration with every tool and router scope `*`. `roles.json` keeps
  schema 1, so an older binary refuses a custom role that names the new permission.
- **MCP settings state file and new `[mcp]` keys**: `[mcp]` gains `locked`, `endpoint`,
  `[mcp.dedicated]` and `[mcp.auth.main|dedicated|kcc|oidc|mtls]` (see `docs/CONFIG.md`);
  existing keys keep their meaning and defaults. Web-managed values live in
  `mcp_settings.json` (schema 1) and are resolved per key as environment, locked kcc.toml
  key, state file, kcc.toml, default; `kcc serve` and `kcc mcp stdio` read MCP settings
  only through that resolver. A role the MCP settings name cannot be deleted. Each MCP
  toolset carries a `safety_reducing` flag (`raw` and `entware-ssh`). Library: `remove_unheld` and
  `holder_counts` take the set of roles the MCP settings hold.
- **New library crate `kcc-ssh`** (no user-visible change yet): SSH to a router's Entware
  only to policy-admitted addresses, with a mandatory pinned ed25519 host key, one
  session per router (four in total), a 256 KiB output cap and connect, auth, read and
  mutation timeouts. Commands come only from a closed typed set (`opkg` list, update,
  install, remove, upgrade; init script list and `start|stop|restart|check`; adding and
  removing kcc's own `authorized_keys` line) whose arguments pass token grammars.
  The fake Entware SSH server now runs the two `authorized_keys` scripts.
- **Live MCP settings and reload fan-out**: toolset, `read_only`, `allow_destructive`
  and `max_result_bytes` changes applied to a running `kcc serve` bind open MCP sessions
  at their next call when they tighten (a tool turned off leaves the next `tools/list`
  and is refused as unknown) and new sessions when they loosen; migration plans survive.
  API key and role reloads (Web pages, state watcher, `SIGHUP`) reach every running MCP
  server; the state watcher and `SIGHUP` start once per `kcc serve`, outside the MCP
  server's start-up. Library: `TransportReload` registers named handles (`register`, `unregister`,
  `set_tools`, no `slot`), succeeds with none registered, and `install_roles` returns
  nothing; `KccMcp::reconfigured` and `KccMcp::publish_gates`; `kcc::server_live::McpApply`.
- **Sealed SSH state per router** (library and state, no user-visible change yet):
  `kcc_app::entware_ssh` keeps a router's enrolment record, kcc's private key and a
  single-use, five-minute probe ticket bound to router, port and actor as sealed files
  `<state>/router-ssh/<id>.sealed`, `<id>.key.sealed` and `<id>.ticket.sealed`; removing a
  router in the Web UI or with `kcc router remove` also wipes them.
- **Dedicated MCP listener**: `[mcp.dedicated] enabled = true` runs a second, MCP-only
  listener (default `127.0.0.1:8444`; no Web UI, no metrics) with the `[server]`
  certificate, a self-signed one generated once into `<state>/mcp/dedicated-cert.pem` and
  `dedicated-key.pem` (owner-only), or none on loopback; `endpoint = "dedicated"` leaves
  the main listener's `/mcp` without tools. A dedicated listener that cannot start is
  skipped at start and logged. A listener whose `oauth` cannot be built (for example
  `external` without an issuer) does not start: the main listener then starts with
  kcc.toml's sign-in settings, the dedicated one is skipped.
- **Live restart of the MCP listeners**: `kcc serve` runs its listeners under a
  supervisor (`kcc::server_listeners::ListenerSupervisor`): a settings change that
  restarts a listener builds and validates the new one first, then stops, serves,
  registers and health-checks it (within 10 s), and reverts to the previous listeners on
  any failure; settings are applied and `mcp_settings.json` written only after that. If a
  previous listener cannot bind again within 10 s, `kcc serve` stops with an error. The
  main listener's `rmcp_server_kit_*` metrics restart from zero at each restart (the
  `kcc_*` series continue); SIGTERM stops both listeners before the existing shutdown
  sequence.
- **Web: Administration > MCP** (`/ui/admin/mcp`, permission ManageMcp): tools,
  endpoints (with the self-signed certificate's SHA-256 fingerprint and a PEM download),
  sign-in per listener, kcc sign-in (token lifetimes and the issuer, or why there is
  none), the identity provider (claim and scope to role rows) and client certificates.
  Each value shows its source; environment and `[mcp] locked` values are read-only, and a
  value set on the Web can be reset to kcc.toml. A change that reduces safety asks for the
  account's password (a wrong one counts toward the sign-in lockout; a lockout ends no
  session). Live changes apply at once; listener changes restart the affected listener in
  the background while the page polls a localized outcome, and a revert leaves
  `mcp_settings.json` unchanged. CA files are uploaded (PEM, at most 64 KiB) into
  `<state>/mcp/mtls-ca.pem` and `<state>/mcp/oidc-ca.pem`, never named by a path. Each
  change is audited as `web.mcp_settings` with the changed key names, the restarted
  listeners and the outcome (`success`, `wrong_password`, `locked`, or the refusal class
  such as `bind` or `settings_changed`). The server page links to it. Library:
  `kcc_web::admin::McpControl` and `WebState::with_mcp_control`;
  `kcc_mcp::registry::definitions::toolsets`.
- **kcc OAuth core** (library and state, no endpoints yet): `kcc_app::mcp_auth` signs MCP
  access tokens as RFC 9068 `at+jwt` JWS with an Ed25519 key (ring) sealed under
  `mcp:oauth-signing` at `<state>/mcp/oauth-signing.sealed` and serves its JWKS; keeps
  public clients in `mcp_oauth_clients.json` (RFC 7591 rules: at most 50, 5 redirect URIs
  of loopback `http`, `https` or reverse-domain schemes, unused ones purged after 24 h)
  with an in-memory per-address limiter; holds consent requests (10 min) and PKCE S256
  codes (60 s, single use) in memory only; and keeps grants in `mcp_oauth_grants.json`
  (refresh tokens as SHA-256 only, rotated on use, reuse revokes the family; 20 per
  account, 500 in total; a password change ends them).

- **MCP client-certificate sign-in (mTLS)**: `[mcp.auth.main] mtls = "optional"` and
  `[mcp.auth.dedicated] mtls = "optional" | "required"` admit MCP clients by a
  certificate from the client CA uploaded on Administration > MCP (PEM, at most 64 KiB,
  one to ten CA certificates, checked with `x509-parser`; stored as
  `<state>/mcp/mtls-ca.pem`, `0644`), with `[mcp.auth.mtls] default_role` and the kit's
  CRL defaults. The page lists the CA's subjects, offers only default roles the
  administrator's role covers, and asks for the password before replacing a CA in use;
  the listeners using it then restart, and a failed restart puts the previous CA back.
  Certificate clients are audited as `mtls:<cn>` and never mark an API key used; the
  health check verifies that a listener asks for a client certificate and, when it is
  required, refuses a client without one. A listener whose CA file is missing or fails
  the checks does not start (main falls back to kcc.toml's sign-in settings). Library:
  `kcc_app::mcp_settings::client_ca`, `McpControl::replace_client_ca`,
  `McpRefusal::ConfirmationRequired` (audit outcome `confirmation_required`),
  `ListenerSupervisor::replace_client_ca`.
- **Sign in to MCP with a kcc account (OAuth 2.1)**: with `[mcp.auth.main|dedicated]
  oauth = "kcc"`, kcc is its own authorization server: discovery
  (`/.well-known/oauth-protected-resource/mcp`, `/.well-known/oauth-authorization-server`),
  dynamic client registration (`/oauth/register`, public clients only, 10 per address an
  hour), `/oauth/authorize` (PKCE S256 only, `resource` required, at most 30 requests per
  address in 10 minutes and 16 pending at once; a full store evicts from the address
  holding the most), the consent page `/ui/oauth/consent?request=<id>` behind the Web login
  (client name marked unverified, redirect host, account and role; the login resumes only
  at a live request), `/oauth/token` (codes 60 s and single use, refresh rotation, reuse
  revokes the family; answers `no-store`), `/oauth/revoke` and `/oauth/jwks`. The kit
  validates the EdDSA tokens through an internal JWKS listener on one loopback port of
  127.0.0.1 and [::1]; every MCP call re-reads the account, the grant and its client, so
  a role change, a disabled or deleted account, a password change, a revoked grant or a
  deleted client counts from the next call. Client names lose Unicode format characters
  (bidi controls) at registration; an oversized protocol request answers `413`
  `invalid_request`, `no-store`, and a wrong method on an `/oauth/*` route `405` with its
  `Allow` header, `invalid_request`, `no-store`. Audit: `web.oauth_consent`, `mcp.oauth_token_issued`,
  `mcp.oauth_refresh_reuse`; kcc token callers are `oauth:<account>`, other identity
  providers `oidc:<name>`. The MCP page refuses kcc sign-in when there is no issuer.
  Library: `kcc_web::oauth`,
  `WebState::with_oauth`, `kcc_mcp::principals::McpPrincipals`,
  `KccMcp::with_principals`; `AccountStanding.must_change_password`;
  `PendingStore::begin(request, from)` takes the client address,
  `kcc_app::mcp_auth::pending::source::address_group`.
  `KccMcp::with_principals`; `AccountStanding.must_change_password`.
- **External OIDC identity provider for MCP** (resource-server mode): a listener with
  `oauth = "external"` accepts the access tokens of `[mcp.auth.oidc]`'s provider, validated
  by the kit (issuer, audience, allowed algorithms, expiry and not-before, a subject
  required, keys from the provider's JWKS); the groups or scopes map to kcc roles, and the
  protected-resource metadata names the provider as the authorization server. A JWKS host
  on a private, loopback or link-local address refuses the listener unless kcc.toml's
  `ssrf_allow_hosts`/`ssrf_allow_cidrs` admit it. The provider's CA bundle
  (`<state>/mcp/oidc-ca.pem`) is checked like the client CA, and replacing it while a
  listener uses it asks for the password and restarts those listeners, putting the
  previous bundle back when they cannot start. `allowed_algorithms` refuses `HS*`, `none`
  and unknown names, and a claim value or scope mapped twice is refused. Callers are
  audited as `oidc:<name>` with characters other than letters, digits and `-._@` written
  as `%XX`. Library: `kcc_web::admin::McpControl::replace_idp_ca`,
  `ListenerSupervisor::replace_idp_ca`, `kcc_app::mcp_settings::idp_ca`,
  `kcc::server_listeners::sign_in::external::ProviderRefusal`; test fake
  `kcc_testkit::fake_idp::FakeIdp` (ES256 and EdDSA, no RSA).
- **Sign-in sources stay under the configuring role.** Changing the identity provider's
  issuer, audience, JWKS URL or role claim, switching a listener to it, or uploading its
  CA bundle now needs a role covering every role its mappings name (kcc.toml mappings
  included), and switching a listener to client certificates or uploading the client CA
  needs a role covering `[mcp.auth.mtls] default_role` (`viewer` when unset). Before, a
  `ManageMcp` role below `admin` could point an existing `admin` mapping at a provider or CA
  it controls. New refusals `SettingsError::ProviderAbove` and
  `SettingsError::CertificatesAbove`, `kcc_app::mcp_settings::sources::TrustAnchor` and
  `McpBase::check_ca_ceiling`; `allowed_algorithms` with spaces around a name and an
  issuer or JWKS URL with a user name or password are now refused by kcc's checks too.
- **Owner-run Entware live suites** (tests only): `live_entware_probe` (read-only: `show
  media`, `show components list`, `show rc` `opkg`, `show version`, `kcc entware status` and the
  shape of one log record), `live_entware_setup` (installs Entware on the spare drive
  `KCC_LIVE_ENTWARE_DRIVE`, never saves, records the installer's log lines) and
  `live_entware_ssh` (enrols kcc's key on port 222, then 22, lists, installs and removes
  `KCC_LIVE_ENTWARE_PACKAGE` (default `nano`), checks one service and always revokes the
  key) in `crates/kcc/tests/live_entware.rs`, with hermetic proofs of their refusals. They
  follow the live env contract in `AGENTS.md`; each writes an anonymized capture and a
  missing variable logs `live-skip:<reason>`. No router has run them yet
  (`docs/BACKLOG.md`).
- **Dependencies for MCP sign-in**: rmcp-server-kit's `oauth` feature and `ring` (kcc's own
  Ed25519 token signing). The feature brings `jsonwebtoken` 11, and with it `rsa` 0.9.10
  (RUSTSEC-2023-0071) and `crypto-bigint` 0.5.5 (RUSTSEC-2026-0387), which `deny.toml` and
  `.cargo/audit.toml` ignore with a reason, an owner decision of 2026-11-22 and a review by
  2027-02-18: kcc and the kit only verify signatures with public keys. Remove the ignores
  when the kit moves to `jsonwebtoken` 12 (`docs/SECURITY.md`, `docs/BACKLOG.md`).

### Changed

- **Entware drive and init-script commands are destructive.** Raw and explorer `opkg disk`,
  `opkg initrc` and `media initialize` now need the Destructive confirmation; `opkg
  dns-override` runs under the fail-safe timer.
- **Container stop timeout 100 s**: `deploy/podman/kcc.container` sets `StopTimeout=100`
  (was 80): 10 s are reserved for stopping the scheduler and 2 s for queued Telegram
  notifications, and the margin grows to 13 s.
- **The container end-to-end run covers notifications and scheduled actions.**
  `deploy/podman/e2e.sh` stores a fake bot token and a chat with `kcc notify`, sends a
  test message to a fake Telegram Bot API, and creates a backup schedule on the Web admin
  page whose "run now" must leave a backup and a Telegram message. The seccomp profile,
  re-traced over these paths, is unchanged: no syscall added or removed.

- **Interface changes fail closed when kcc cannot tell which interface carries its
  connection.** When no router interface owns the address kcc reaches the router at (a
  relay, address translation or the cloud path), a change to any interface (taking it down,
  its security level or address, the MTU, identity, PPP password, "connect via" or default
  route of an internet connection, a firewall binding or Wi-Fi schedule on it, a segment or
  VPN connection naming it) is now a management change, except on a bridge whose
  neighbours in the router's ARP or hotspot records are all on other interfaces: it asks for the fail-safe
  confirmation on every surface (the Web dialog, MCP `confirm_required`, the CLI's `--yes`)
  and runs inside the router's recovery timer. It used to run as a plain write except on
  a bridge or a bridge member. When kcc does know the interface, creating a connection
  stays a plain write. `ManagementVerdict::risk` no longer takes the interface name, and
  `wan::plan_dhcp` and `wan::plan_static_address` no longer take the unused one.
- **Test kit: `FakeRouterBuilder::reached_directly`.** It lists `Loopback0` owning
  `127.0.0.1`, the address the fake router is reached on, so kcc can tell which interface
  carries its connection, as on a router reached directly. Without it (the default, and
  the `kcc-fake-router` binary) no interface owns that address.
- **A password typed for a router user wins over a same-realm hash.** When a migration or
  preset source carries `user <name> password md5|nt` made on a router with the target's
  realm and you typed a password for that user (CLI `--user-password <user>=<file>`), kcc
  now sends `user <name> password plain` with it instead of copying the hash. Before, the
  hash was copied and the typed password ignored; a run that changed kcc's own login then
  reconnected with a password the router did not have and ended only when the fail-safe
  timer restored the router. Without a typed password a same-realm hash is still copied,
  and for kcc's own login the run is still refused with "router password required" before
  anything is sent.
- **A stopped migration says how many lines it applied.** `kcc migrate apply` and
  `kcc preset apply` report a run that failed after its first migrated line with the
  failure's exit code (6 for a router failure or a router-side rollback) and how many lines
  were applied before it stopped, or, when the rollback left the router still restarting,
  that it is restarting with its saved configuration. Rolling back a run that is already back on its saved
  configuration (the router restored itself) sends nothing and succeeds on every surface;
  before, it was refused as invalid input, so the CLI printed "The request was rejected
  before anything was sent." with exit 4 after lines had been applied.
- **Test kit: the fake router's request log keeps every parser line.**
  `kcc_testkit::RequestRecord::commands()` (new) lists every root `parse` line of a request
  in body order, a batch included, with secret-bearing lines (now also `crypto ike key`) as
  `None`; lines are attached to their own request even when requests overlap.
  `RequestRecord::command()` stays the last line of the request. The new
  `kcc_testkit::leak::contains_secret` finds a test secret in its JSON, `Debug` and
  CLI-quoted forms as well, and the secret-leak tests use it.
- **Test kit: shared safety-bracket helpers.** The new `kcc_testkit::bracket` module holds
  the arm and disarm lines of each recovery mechanism (`Recovery`) and the shared table of
  bracket failure fates with the fault that causes each (`Fate`); the Web, MCP and
  domain tests use it instead of their own copies.
- **Release tags, container image tags and labels.** Release tags carry no `v` prefix
  (`1.0.0`). A prerelease tag (one with a `-`, such as `1.1.0-rc.1`) is published only
  under its own tag and does not move `:latest`, so a Quadlet unit or `run.sh` on
  `:latest` stays on the last stable release. The image's
  `org.opencontainers.image.version` label carries the tag's version. Images and release
  archives are published only after every CI gate passes.
- **The seccomp profile filters only `x86_64` and `aarch64`.** The 32-bit `x86`, `x32`
  and `arm` ABIs, which the image never uses, are no longer allowed. The profile is
  regenerated from the union of two traces (`deploy/podman/README.md`).
- **`cargo xtask seccomp gen --check-missing`** fails only when a freshly traced syscall
  is missing from the committed profile; CI's container drift check now runs it and
  blocks instead of only reporting.
- **Seccomp traces on both architectures.** The container workflow traces the shipped
  binary twice on its amd64 and its arm64 runner, runs the drift check on both, and
  uploads the traces as the `seccomp-trace-amd64` and `seccomp-trace-arm64` artifacts
  the profile is regenerated from (`deploy/podman/README.md`).
- **The seccomp profile allows `fchmodat`.** arm64 has no `chmod` and uses `fchmodat`
  instead, so the arm64 image could not create its state directory under the profile
  (`state I/O on /var/lib/kcc: Operation not permitted`). The profile is regenerated from
  native amd64 and arm64 traces.
- **The seccomp profile allows `sched_yield`.** It is a runtime spin-yield that shows up
  intermittently in the amd64 traces; the profile is regenerated from the union of the
  amd64 and arm64 traces.
- **Every live suite needs a test-device profile.** Each `live_*` suite, read-only ones
  included, requires `KCC_LIVE_TARGET_CONFIG`: a `kcc.toml` whose profile for the router
  has `test_device = true` and whose `[outbound] allowed_networks` admits it. The profile
  is checked before the router is contacted, and `KCC_LIVE_ALLOW_SERIAL` now covers every
  router a suite contacts, the migration source included. A missing variable still logs
  `live-skip:<reason>` and returns (`AGENTS.md`, "Live env contract").
- **`cargo xtask cancel-safety` covers every async function.** It checked only fully
  `pub` ones; it now fails for any async function without a `// cancel-safe:` or
  `// NOT cancel-safe:` comment, whatever its visibility. A function that can reach a
  router sign-in is NOT cancel-safe, because a cancelled sign-in can leave an orphaned
  router session, so router reads are marked that way.
- **`cargo xtask assets-check` rejects every way around HTML escaping.** The `safe`
  filter, `{% filter safe %}`, the `none` escaper and the safe-HTML marker outside
  `markup.rs` and `lib.rs` fail the gate. Pre-rendered HTML travels as a child template
  marked with `fragment!` or as `markup::Rendered`, never as a `String`.
- **`cargo xtask profile-eq` compares lint levels with the vendored profile.** The root
  `[workspace.lints]` must equal the `[workspace.lints.rust]` block of
  `docs/rust-guidelines/RUST_GUIDELINES.md`, levels and priorities included, so a lint
  lowered from `deny` to `warn` fails the gate; a missing block is an error.
- **Dependency vetting uses imported audits.** `cargo vet` imports the audits of
  bytecode-alliance, embark-studios, google, mozilla, ISRG and Zcash, `xtask/` has its own
  `supply-chain/` checked by the CI xtask job, and a bump adds an exemption only for a
  crate no imported set covers (`CONTRIBUTING.md`, "Dependency bumps"). `kcc-rci` uses
  `getrandom` 0.4.
- **The end-to-end scripts fail on any error.** Each step of `deploy/podman/e2e.sh` and
  `live-e2e.sh` runs with `set -e`, so a failure in the middle of a step fails it, and
  the clean-up stops the processes it started instead of hanging.
  `scripts/live/web-smoke.sh` passes the password through a 0600 `--env-file`, not a
  command-line argument.
- **`kcc.toml` router profiles follow the same rules as the others.** A `[[routers]]`
  `url` must be an origin (no path, query or fragment) and is refused by `kcc.toml`
  validation with the field named, where it was accepted and then failed when the
  registry was built; a router added with the Web UI or `kcc router add` now has a
  malformed TLS pin refused when it is stored instead of when kcc connects.
- **`kcc backup diff` compares what changed, in order.** It compared sets of redacted
  lines, so a changed secret, a reordered command or a repeated command showed no
  difference. It now compares the complete text of every command in order (as the Web UI
  does) and prints the removed and added commands redacted, `kcc` refuses a difference
  too large to compare in order with exit 4, and its help no longer says "Count".
- **Rollback finishes and `preset delete` are confirmed like the other destructive
  actions.** `--finish rollback` of `kcc migrate apply`, `kcc preset apply` and `kcc copy`
  needs `--confirm-destructive <router>` in addition to `--yes`, and `kcc preset delete
  <id>` needs `--confirm-destructive <id>`; a refusal exits 10 before anything is sent.
- **Rollback results say `"unsaved": false`.** `kcc config failsafe rollback` and `kcc
  migrate finish rollback` reported `"unsaved": true` after the router restored its saved
  configuration.
- **`--json` covers argument errors.** An unknown flag or a missing argument prints the
  `{"error": {"kind": "usage", ...}}` object on stderr and exits 2; help and version are
  unchanged.
- **A missing confirmation names the router** instead of `-`.
- **Secret writes prove the new value.** Setting the password of a router account (also
  the VPN server account password), a PPP connection or a Wi-Fi access point now reads the
  stored, encoded value from the running configuration before the write and fails with
  `VerificationFailed` (MCP `verification_failed`, CLI exit as for any read-back failure)
  naming the setting, never the secret, when it has not changed afterwards. A router that
  acknowledges but ignores the write no longer passes. Setting the value an account,
  connection or access point already has is now reported the same way (the stored value
  did not change). If the running configuration cannot be read before the write, nothing
  is sent. New public API: `PresencePredicate::ConfigSecretReplaced` and
  `VerificationSpec::replaced`; the Web success message for these writes says that the
  stored value changed (`web-secret-changed`).
- **Firewall rules with ports need TCP or UDP.** A firewall rule with a source or
  destination port on `icmp`, `esp`, `gre`, `ipip` or `ip` is refused while planning as a
  validation error on the field `source-port` or `destination-port` (CLI exit 4, MCP
  `validation_failed`), before anything is sent; it was refused before as an internal line
  error.
- **Firewall reorder goes through the domain planner.** The Web "Move up"/"Move down"
  actions plan the move with `firewall::change::plan_order_rule`
  (`access-list <list> rule <index> order <position>`, validated as `index` and
  `new-index`) instead of building their own line. The public reader
  `firewall::read::configured_rules` is replaced by `configured_list(router, list)`, which
  returns `ListedRule` entries.
- **DHCP pools: one DNS server, a clearable DNS field, no silent overwrite.** A pool
  with more than one DNS server is refused before anything is sent: `kcc dhcp pool`
  with a second `--dns` exits 4 (validation, field `dns`), MCP answers
  `validation_failed`, and the Web pool editor shows the new field error
  `web-dhcp-error-dns-one` (it now shows every DNS server the router reports, instead of
  keeping only the first). An empty DNS field in the Web editor sends
  `no ip dhcp pool <name> dns-server` and is read back as absent. "Add pool" refuses a
  name the router already has (field error `web-dhcp-error-name-taken` under `name`).
- **`kcc dhcp pool` needs `--gateway`, and a replace needs the options it would reset.**
  `--gateway` is required (it no longer defaults to `--begin`, a client address).
  `--lease-seconds` and `--state` have no clap defaults any more: a new pool still gets
  86400 and `on`, but replacing a pool the router already has without them exits 2 with
  `cli-dhcp-pool-replace-needs` and sends nothing. An omitted `--interface` or `--dns`
  keeps the pool's own, as before.
- **Client and DHCP read-back runs before the audit entry.** The `show ip hotspot` checks
  of client host changes and the `show rc ip dhcp host` check of a static lease are now
  verifications of the workflow change itself, so they run before the
  `router.change_cli` entry is written. A failed check leaves no entry claiming the
  change applied; only the front end's failure entry records it. Host verifications
  compare the MAC address in lower case, as the router reports it. A failed check now
  names the resource it read (`show/ip/hotspot`, `show/rc/ip/dhcp/host`) as the
  `verification_failed` field instead of `client/<mac>` or `static-lease/<mac>`.

- **Metric changes.** `kcc_metrics_series_dropped_total` (a counter that grew on every
  scrape) is replaced by the gauge `kcc_metrics_series_dropped`: the number of per-client
  series left out at the latest scrape, per router. The free-text interface `description`
  is no longer a label of `keenetic_interface_up` (labels `router`, `interface`, `type`);
  it moved to the new info family `keenetic_interface_info{router,interface,description}`,
  always 1. The `kcc_jobs` gauge is exact again after the job event stream lags: every
  counted job is settled from its record. The Grafana dashboard follows (the dropped-series
  panel, a new `keenetic_interface_info` query in the interface table).

- **The catalog itself classifies every raw DELETE as destructive.** `kcc_catalog`'s
  validation used to return the risk of the removed command (often `Write`) and each front
  end raised a DELETE to destructive on its own; `ValidatedRequest::risk` is now
  `Destructive` for every DELETE, and the MCP `kcc_rci_delete`, `kcc rci delete` and the
  Web RCI console take it from there. Their gates are unchanged. A generated argument type
  the runtime does not know now fails the catalog load (`InvalidGeneratedCatalog`) instead
  of becoming unconstrained text.

- **A raw batch that fails part-way is audited for what was applied.** A batch larger than
  one request (about 900 KiB) is sent in chunks. When a later chunk fails, the earlier
  chunks were already applied: the change is now audited as `router.change_batch` with a
  partial outcome and the params `{"error":"request_failed","succeeded":N,"failed":N,"unanswered":N}`
  (counts only), and the request error is returned. Before, nothing was audited. A router
  reply with fewer or more answers than items is now an error (the response could not be
  decoded) instead of a success counted over the answers present.
- **Router status items are judged by their level alone.** An item whose `status` level is
  unknown is treated as an error, and an `error` item whose code, subsystem or message is a
  number or missing is still an error. Before, such items were ignored and the reply
  counted as a success.
- **Self-metrics count every router request and login.** Batches, configuration downloads
  and uploads, identity detection, background operations (ping, traceroute, live logs) and
  factory-setup clients now count in `kcc_router_requests_total`,
  `kcc_router_request_duration_seconds` and `kcc_router_auth_total`; the factory-setup
  sign-in check also waits for the router's request budget like every other request.

- **New setting `[outbound] argon2_max_iterations` (default 16, 1 to 64).** At ndw4 sign-in
  a router asking for more Argon2 iterations than this is refused ("router authentication
  cost exceeds local policy") before any key is derived. Before, any count up to the
  protocol maximum of 64 was accepted. Raise the setting for a router that needs more.
- **A read timeout is the same error on every sign-in path.** Under token, HTTP digest and
  ndw4 sign-in a router that stops answering is now reported as a timeout, as it already was
  for ndw2, instead of a transport failure.
- **A management change is refused while somebody else's recovery timer runs.** When the
  router's fail-safe timer is already active (armed with `kcc config failsafe arm`, the
  Web UI or a migration), a management change on any surface is refused before anything
  is sent, with the message `management-timer-in-use` (CLI exit 5, MCP `conflict`, Web
  audit outcome `conflict`). Before, the change's own 300-second bracket replaced that
  timer and then disarmed it, so the operator's safety net was silently gone. A request
  the Web no longer holds is now reported as unowned instead of as a dead audit writer.
- **A component commit job completes only after the router restarted.** It waits (at
  most 15 minutes) until the router went down and came back, reports progress 60 once it
  went down, and completes only when the restarted router has every queued installation
  and none of the queued removals; otherwise it fails. Before, it completed on the first
  answer after the commit, while the router was still flashing, and reported the old
  components.

- **The conflict check refuses a change by any other client.** A write, save or commit
  is now refused when the router's configuration checksum differs from the state kcc last
  observed after its own writes, whoever changed it. It used to require a different
  last-changing agent as well, but every RCI client (another kcc, a script, the router's
  web interface) reports the same agent as kcc, so such changes went unnoticed. kcc's own
  earlier writes in the same change are never a conflict.
- **Wizard runs are bounded.** A user keeps at most 10 unfinished runs of the migration
  wizard and 10 of presets and copy settings; another start is refused (422, audited as
  `refused` with `reason: "limit"`). A run unchanged for a day counts as abandoned and no
  longer counts. Runs of either wizard unchanged for 30 days are deleted when the wizard's
  page is next opened, preset runs included (before, only a copy run's sealed settings
  were dropped after a day). The run lists read a per-wizard owner index
  (`<state>/migrations/index-wizard.json`, `index-preset.json`), rebuilt from the runs when
  missing or unreadable, instead of every run.
- **An unfinished apply lets the router go when its recovery timer ends.** A Web wizard
  apply or an MCP migration or preset apply that nobody commits, keeps or rolls back
  releases the router's write lease once the armed fail-safe interval has passed since the
  last renewal; the Web run ends as rolled back by the router, the MCP record is closed.
  MCP keeps a record without a lease for an hour and at most 64 unapplied plans (oldest
  forgotten first); a plan is refused with `conflict` while an apply on its target runs.

- **The Web audit page and export respect the viewer's router scope.** A role scoped to
  some routers no longer sees entries of other routers, and entries that name no router
  are shown only to roles scoped to all routers (empty scope or `*`). The page verifies the
  chain once and reuses the result until an audit file's length or modification time
  changes, formats only the shown page, and the export is streamed.

- **Audit request ids are unique.** Every `request_id` in the audit log (and the one MCP
  returns with a tool result) is now `<prefix>-<nonce>-<n>`: a random 64-bit nonce per
  process in hex and a counter, for example `web-3f9c0a1e5b7d2468-12`. Workflow entries
  used `change-<unix-ts>` and `save-<unix-ts>`, CLI entries `cli-<unix-ts>` and credential
  migrations `startup-<unix-ts>`, so entries from the same second shared an id; Web and
  MCP ids (`web-<n>`, `mcp-<n>`) restarted with every process. All entries of one change
  set now share the set's id (a library caller can pass its own with
  `ChangeSet::with_request_id`), and all entries of one CLI run share the run's id. A
  reboot or factory reset result (`TerminalCliChangeResult`) keeps its audit receipt and
  serializes `"audit_pending": true` while its entry is still queued.
- **Router URLs with an IPv6 literal work.** A router URL such as `http://[fd00::1]` was
  always refused as outside the outbound policy, because kcc looked the bracketed text up
  as a host name. A literal IPv4 or IPv6 address is now checked as an address.
- **Unused VPN-server secret gate removed**: `kcc_domain::vpn_servers::secrets::RevealSecrets`
  (and its `read_stored`) had no caller, recorded no audit entry and did not bind its
  router-scope check to the router it read.
- **Unused library entry points removed**: `kcc_migrate::source::MigrationSource`,
  `LiveRouterProfile`, `load_source` and `SourceConfig::from_live`,
  `kcc_migrate::inventory::InventoryClient::connect` and `kcc_rci::RciClient::connect`.
  They connected with a built-in policy instead of `[outbound]`; kcc reaches routers
  only through the registry's policy-checked clients (`InventoryClient::from_client`).
- **Sealed state is bound to its record type.** Every value sealed with the master key
  carries its record type and owner as associated data: `router:<id>`,
  `router:<id>:token` and `router:<id>:read` for router credentials, and
  `account:<username>` for web account password hashes (backups, presets and migration
  parts already had their own prefixes and keep them). A router password and an account
  of the same name can no longer be swapped. Router credential records are now schema 2.
  State written by earlier builds is not readable and there is no upgrade path (kcc has no
  deployments): a schema-1 router credential record is refused as an invalid record, and
  signing in to an account whose hash an earlier build sealed fails with an error (the
  Web UI answers 500) instead of "invalid username or password".
- **Credential store paths check the router id.** `CredentialStore::open`, `exists`,
  `manages`, `sealed_path`, `legacy_path` and `remove` refuse an invalid router id with
  `CredentialError::Record` before they build a path, as their documentation said; they
  used to build the path from it.
- **One slow router no longer holds up the others.** The shared client of each router
  is built on its own, and its credential files are read off the async workers, so a
  router whose name resolves slowly or whose credential read stalls delays only requests
  to that router.

- **One error vocabulary for changes**: a domain failure met inside a change is worded the
  same way on the Web UI, MCP and the CLI. On MCP, `kcc_interfaces_write` failures now
  carry their own code (`verification_failed` with its `field`, `forbidden`,
  `router_unreachable`, `router_rejected`, `validation_failed`, ...) instead of always
  `conflict`; a CLI line that cannot carry its request (ports on an `icmp`, `esp`, `gre`,
  `ipip` or `ip` rule, a DNS route with neither gateway nor interface) answers
  `validation_failed` instead of `internal`, and so does removing a firewall rule that is
  absent. `resources/read` answers `router_unreachable` (was `internal`) for a router that
  does not answer and for a name no router profile has, without polling it, and audits a
  read outside the caller's scope as a `forbidden` attempt of `mcp.resources_read`.
  `kcc_migration_plan` reports a system mode kcc does not know by the router's own name
  (was `other("<name>")`). On the Web UI, a change the role may not make is answered
  403 on every page. Logs and CLI messages name an unsupported firmware, an undecodable
  configuration and an unexpected response body instead of "invalid last-change
  response"; the CLI exit classes are unchanged.

- **Rust 1.100.0**: the minimum supported Rust version (`rust-version`) and the pinned
  toolchain of CI, the release and container builds and the `Containerfile` builder
  are now 1.100.0.

- **Audit format of refused and failed attempts**: every surface records them the same
  way: outcome `forbidden` with `reason: "forbidden"`, `refused` with a `reason` code,
  or `failed` with an `error` code, plus `fail_safe_armed: true` only when the recovery
  timer may still be armed. A Web change that left the timer armed used to be audited
  with the outcome `fail_safe_armed`; it is now `failed` with `fail_safe_armed: true`
  next to the page's own parameters. Web migration and preset finishes add
  `error: "router"`, CLI permission refusals add `reason: "forbidden"`, and a CLI
  failure with no timer armed no longer writes `fail_safe_armed: false`. The CLI now
  audits a missing confirmation as `cli.refused` with outcome `refused` and
  `reason: "confirm_required"`. The hash chain and success entries are unchanged.

- **Operators can apply migrations, presets and settings copies**: an apply needs `Read`,
  `Migrate`, `Write` and `Save` on every surface, so the built-in `operator` role can
  apply and finish by keeping or saving. The recovery timer around the run is armed,
  kept alive and disarmed under the run's `Migrate` instead of `Destructive`, and
  rolling back a failed run needs nothing more. `Destructive` is still checked before
  any router request for a rollback finish (`--finish rollback`, `migrate finish
  rollback`, `preset finish <run> rollback`, the Web rollback buttons and
  `kcc_migration_finish` with `rollback`, which now answers `forbidden` without it), a
  plan that installs components, a raw restore, and explicit timer control
  (`kcc config failsafe arm|rollback`, `kcc config keep-alive`, the Web standalone
  rollback). Finishing a kept migration or preset in scheduled-reboot mode no longer
  needs `Destructive`. MCP raw management changes still need
  `[mcp] allow_destructive = true`.

- **Management changes need only their own permission**: on the CLI, the Web UI and MCP,
  a role that holds a change's own permission (`Write`, `RawRci`, `Migrate`) can make a
  management change and arm and disarm the recovery timer around it. `Destructive` is
  checked only for a destructive risk (removals, deletions, the raw timer commands) and
  for explicit timer control. Interface changes no longer arm a timer of their own: they
  run in the same bracket as every other management change, which uses the scheduled
  reboot on an extender, access point or repeater and the native timer in router mode.
  The server switch is unchanged: raw management changes over MCP still need
  `[mcp] allow_destructive = true` and `confirm: true`.

- **Every Web change asks for the confirmation its planned risk needs**: the Web kit
  derives the dialog from the risk the domain planned, so no page can run a management
  or destructive change without one. A management change shows the dialog explaining the
  fail-safe timer and sends nothing until confirmed; a destructive one asks for the
  router name typed, unless the page's own dialog already asked for a name. Newly asked:
  disabling the access point kcc reaches the router through, its Wi-Fi schedule, a
  segment created on the interface or access point kcc uses, internet connection
  settings and priority order when the domain plans them as management changes, and
  releasing the KeenDNS name kcc reaches the router by (now a management change, run
  inside the fail-safe timer). A role that may not take the planned risk is refused
  without a dialog. A destructive change that also changes how kcc reaches the router
  keeps the fail-safe timer.

- **Firewall pages follow the shared permission rule**: a management firewall change
  (a list applied to, or a rule of a list on, the interface kcc reaches the router
  through) needs only the change's own `Write`, as on every other page; it no longer
  needs `Destructive`. It still asks first and runs inside the fail-safe timer.

- **The recovery mode comes from fresh router facts**: every surface chooses the native
  fail-safe timer or the scheduled reboot with one rule (see `router_mode_unknown`
  above). A router whose mode is unknown is refused before anything is sent: the CLI
  exits 10, the Web UI shows a message saying so, and MCP answers `router_mode_unknown`.

- **Finishing a bracket is one step**: `kcc config failsafe commit` in router mode now
  sends the native commit and then saves, as migration and preset finishes do.
  `kcc config failsafe rollback` and `kcc preset finish <run> rollback` on a router in
  extender, access-point or repeater mode reboot it at once instead of sending the native
  rollback, and say so (`failsafe-rollback-rebooting`).

- **Web changes end even when the browser leaves**: every Web write is owned by the server
  from the moment it reaches the router, so an ordinary write the router applied is
  audited and a management change is disarmed whatever the browser does. The migration
  and preset finish routes use the same budget (they no longer answer 408 at 30 s and
  drop the rollback). `kcc serve` and `kcc mcp stdio` wait for the open brackets of every
  surface (at most 10 s) before they exit. A write the server could not own is refused
  before anything is sent, with its own message.

- **`kcc migrate apply` asks before it touches the router**: it asks for confirmation on
  the terminal, or takes `--yes`. A refusal exits 10, sends nothing and is audited as
  `cli.refused` with `reason: "confirm_required"`. Scripts that call `kcc migrate apply`
  without a terminal must add `--yes`.

- **The CLI says "Done." or "not saved yet" by what happened**: a command that sends no
  configuration (for example `kcc components check-update`) prints `Done.`, and the
  "not saved yet" line appears only when the router reports unsaved configuration. CLI
  apply refusals name the missing permission, or say the role is not allowed on this
  router.

- **Control characters in names and descriptions are refused**: `kcc` no longer sends a
  tab, newline, NUL or other control character in an interface description, firewall rule
  description, Wi-Fi name, mesh member or similar text to the router CLI. It used to turn
  them into escapes the router read as letters. Quoting of ordinary text, quotes,
  backslashes and Unicode is unchanged.

- **`StopTimeout=80` in the Quadlet unit** (`deploy/podman/kcc.container`): the stop timeout
  now covers the whole shutdown budget (server shutdown 30 s, open brackets 10 s, job
  drain 30 s, audit flush 5 s, margin 5 s).

- **Toolchain gates**: the CI gate tools (cargo-deny, cargo-audit, cargo-vet,
  cargo-machete, taplo) are pinned, and Cargo ignores crate versions published less than
  three days ago (`.cargo/config.toml`).

- **Maintenance**: the Web UI's pages share one submit pipeline, form, confirmation and
  table kit and one wizard engine for migrations and presets (routes, HTML ids and form
  field names are unchanged); the workspace takes shared dependency versions from
  `[workspace.dependencies]` and `Cargo.lock` is unchanged; unused code and unused
  message keys were deleted.

- **KeenDNS proxy upstream is checked as sent**: the upstream line
  (`ip http proxy <name> upstream <protocol> <host> <port>`) is validated against the
  catalog before it is planned, on the Web, MCP and CLI alike. The protocol must be
  `http`, `https` or `connect`, the host an IP address, a MAC address or a host name
  (the catalog now types the command's `fqdn` form as a host name instead of the
  literal word `FQDN`), and the port 1 to 65535. Before, the protocol and host were
  checked only as one CLI word each, and MCP and the CLI accepted port 0.

- **Free text is quoted and identifiers are single words in router command lines**, on
  the Web, MCP and CLI alike:
  - Client registration names, connection-policy descriptions, DNS filter-profile and
    FQDN-group descriptions, and schedule descriptions are sent as one quoted word, so a
    name or description with spaces (for example `Anna phone`) is kept whole. Schedule
    descriptions with spaces are now accepted by MCP and the CLI.
  - An empty registration name is refused. Before, an MCP `access`, `schedule`, `policy`
    or `priority` change on an unregistered client with no `value` sent
    `known host  <mac>`.
  - DHCP pool names and access-list names (firewall rules and bindings) must be router
    object names: letters, digits and `_ . / : -`, up to 64 characters. A name with
    spaces is refused.
  - DNS names, upstream fields and NextDNS tokens, VPN client interface names, WireGuard
    peer keys and other VPN client fields, and crypto-map names must each be one word.
  - The static-lease and client-registration MAC must be a MAC address
    (`kcc_dhcp_write`, `kcc_clients_write`, `kcc dhcp static-lease`,
    `kcc clients register`).
  - The CLI registers an unregistered client under its router-reported name with every
    character other than letters, digits, `_` and `.` replaced by `-`, like the Web
    clients page; before, it used the reported name unchanged.

- **A router command line is sent only with the request it was checked as**: every CLI
  line kcc sends (Web, MCP, CLI, migration) must render the catalog request that was
  planned, previewed and audited for it: the same command and the same argument values,
  a quoted word read as its text, and for an unvalidated raw line exactly the line that
  was authorized. Any other pairing is refused before anything is sent. Lines that did
  not follow the catalog grammar now do:
  - An IPv6 static route names the interface before the gateway
    (`ipv6 route <prefix> <interface> <gateway>`), as the manual documents.
  - A DNS filter-profile description is sent as
    `dns-proxy filter profile <name> description <text>`.
  - Disabling an interface or an access point is planned and audited as `interface down`
    (was `interface up` with `no`); the line sent is unchanged.
  - Deleting a segment is planned and audited as the `no` commands it sends
    (`interface`, `interface include`, `ip dhcp pool`, `ip nat`, `ip hotspot policy`,
    `ip policy`, `interface switchport trunk`), and creating its VLAN interface as
    `interface vlan-id`.
  - A static lease is validated with its host and its address as separate arguments.
  - Moving a firewall rule validates the new position (`order <new-index>`).
  - Refused while planning: a DNS route with neither a gateway nor an interface, and a
    firewall rule with ports on a protocol other than `tcp` or `udp`; the manuals
    document neither.

- **The command catalogs read more of the manuals' syntax**, so the CLI console, the MCP
  `kcc_cli_parse` tool and migration accept these documented forms: commands whose
  synopsis starts with their own group (`vpn-server`, `sstp-server`, `oc-server`, `ndns`,
  `nextdns`, `system`, `show` commands), commands documented with several synopsis lines
  (the `icmp`, `esp`, `gre`, `ipip` and `ip` forms of `access-list permit` and `deny`),
  `<address>:<port>` arguments (`system log server`, `interface wireguard peer endpoint`)
  written as one word or as two, optional arguments the manuals print without argument
  markers (for example `ip dhcp host <host> [<mac>] [<ip>]`, `no known host <mac>`,
  `no interface <port> switchport trunk vlan <vid>`, and the `ip route` metric, now also
  on 4.3), and the `order <new-index>` argument of `access-list rule`. Synopsis errata in
  `catalog/synopsis-errata.json` correct `nextdns assign` and `oc-server pool-range` and
  add the undocumented `interface <name> vlan-id <vid>` that segments send; migration
  still does not replay `vlan-id` lines.
- **`--from` takes the same sources everywhere.** `kcc migrate plan|report|apply`,
  `kcc preset capture` and `kcc copy` accept `<router-id>` or `router:<id>`,
  `backup:<router>/<name>` and `file:<path>`; `migrate` now also takes a bare router id.
  An unknown `<scheme>:` prefix or an empty router, backup or path is a usage error
  (exit 2) in every command.
- **Forwarded router log times are labelled naive local time.** A router writes its log
  times in its own time zone without an offset, and kcc does not know that offset.
  Elasticsearch, OpenSearch and stdout documents now carry `@timestamp` without an offset
  (`2026-11-06T12:00:01`, it used to claim `+00:00`); Loki entries carry the same wall-clock
  digits as Unix nanoseconds, as before. In `kcc-telemetry`, `LogRecord::ts` is a
  `NaiveDateTime`, and `parse_records` takes kcc's UTC clock (only to infer the year) and
  returns `ParsedLog`.
- **The Loki `level` label has a fixed set of values**: `error`, `warning`, `info`, `debug`
  and `other`. A severity word the router sends outside that set becomes `other` instead of
  a new stream label.

- **Two VPN refusals name their field.** An IPsec virtual-IP pool with neither or both of
  `end` and `size` is refused as an invalid `end` before the catalog is asked (it was an
  unknown field `invalid`), and a WireGuard import with an IPv6 `AllowedIPs` range is
  refused as an invalid `address` (it was an invalid `mask`); both stay validation
  refusals (CLI exit 4, MCP `validation_failed`).

- **Migration verification no longer needs Internet access or `Bridge0`.** The Internet
  check is recorded in the apply report (`ApplyReport.internet`) and never fails
  verification, so a target pre-staged on the bench without an uplink can be verified and
  committed. The management interface is the interface whose address kcc connects to (from
  `show interface`), not the first bridge: verification checks that interface's link and
  reports it (`ApplyReport.management_interface`), and `TargetInventory.management_interface`
  is that interface, or `None` when no interface holds the address. Planning then treats
  an address or security-level change of any bridge as a management change
  (`TargetInventory::may_carry_management`), and verification checks no link.
- **Migration reports show the redacted command text.** Every item of the JSON, Markdown
  and HTML report (Web download, `kcc migrate report`, MCP plan and preset reports) carries
  its source and resulting line with secrets replaced by `<redacted>`, instead of
  `<redacted> -> <redacted>`; preset reports list their items (they were empty). The
  report headings and the HTML `lang` come from the user's language;
  `MigrationReport::to_markdown` and `to_html` take a `Locale`. Markdown code spans can no
  longer be broken out of by backticks in a command. The report JSON shape and
  `schema_version` 1 are unchanged.

- **Typed classification reasons and inputs in `kcc_migrate`.** A classified line carries
  `ClassifiedItem::reason`, a `rules::reason::Reason`, instead of the string
  `reason_key`, and `ClassifiedItem::input`, a `rules::reason::NeededInput` (a component to
  install, a user's new password, the reconnect URL); `needed_input` stays as its words.
  A preset item's `reason` is a `presets::plan::reason::PresetReason`, and `PresetInput`
  can be matched exhaustively. The names in plans, reports, the plan JSON, the report JSON
  and the MCP `reason` fields are unchanged; a rule file naming an unknown reason fails
  to load. The engine's three maps collect from `MapEntry`s (`FromIterator`).
- **`UpdateCheck` keeps the firmware-update results.** The Web UI's second cache on top
  of the check is gone: `UpdateCheck::cached` returns the latest result and whether a
  check is due, and the dashboard starts a check only then. A check that reached the
  router but got no answer is not repeated until the six hours pass.
- **Dependencies at the latest version past the three-day cooldown**: `sha3` 0.11 -> 0.12
  (the only semver-incompatible update; ndw4 sign-in now computes HMAC-SHA3-512 with
  `hmac::SimpleHmac`, same output), `rmcp` 3.9.0 -> 3.10.0 and the compatible updates
  `cargo update` selects, in both workspaces; the CI gate tools cargo-deny 0.20.2 and
  cargo-audit 0.23.0. No behaviour change.
- **Compatible updates past the cooldown**: `clap` 4.6.8, `clap_complete` 4.6.12,
  `clap_derive` 4.6.8, `clap_lex` 1.1.2 and `uuid` 1.29.3 in the root workspace; `clap`,
  `clap_derive` and `clap_lex` in xtask. No behaviour change. `jiff` 1.0.1 is held back
  until its cooldown ends.
- **CI components at their latest versions**: the gate tools cargo-deny 0.21.0 and
  cargo-machete 0.10.1, `taiki-e/install-action` v2.90.6 (the pin's comment now names
  the exact release instead of `v2`), the newest `dtolnay/rust-toolchain` master commit,
  and the current digests of the `rust:1.100.0-alpine` and `distroless/static-debian13`
  base images. The macOS release build moves from the retired `macos-14` runner to
  `macos-26`. Dependabot now also proposes base-image updates, with the same 3-day
  cooldown. cargo-deny 0.22.0 and cargo-vet 0.10.4 wait for an install-action release
  past the cooldown that lists them. No behaviour change.
- **CI gate tools cargo-deny 0.22.0 and cargo-vet 0.10.4**, installed through
  `taiki-e/install-action` v2.90.8, whose manifest lists both. No behaviour change.
- **CI components moved to** the rustfmt nightly `nightly-2026-11-22` and the current
  digest of the `distroless/static-debian13` base image. cargo-deny 0.22.1 waits for an
  install-action release past the cooldown that lists it. No behaviour change.
- **SSH client library `russh` 0.65.2 -> 0.65.4** for its client-side security fixes:
  the host key and its signature must match the negotiated host-key algorithm, the reply
  queue no longer grows on unanswered authentication failures, and channel-open
  confirmations and failures are accepted only for channels waiting for one. Also
  `hashbrown` 0.17.2 and `jiff`/`jiff-static` 1.0.2 in both workspaces; `generic-array`
  1.4.5 leaves the dependency tree. No behaviour change.

### Removed

- **Copy numbers on backups made in the same second.** The configuration page probed the
  store and renamed a second backup of the same reason in the same second to
  `manual--2` (up to `--9`, then refused it with "a backup for the same reason was stored
  a moment ago"). The store already gives such a backup its own name
  (`<second>-1-<reason>.txt`), so every backup now keeps its reason and none is refused
  for its second; an uploaded file's name keeps up to 41 characters (was 38). A
  `--N` reason stored by an earlier build is shown as it is stored.

- **Duplicate CLI spellings.** `kcc diagnostics log [--lines N]` (use `kcc log read
  [--lines N]`, which reads the same log) and the `ppp` kind of `kcc vpn secret` (use
  `kcc wan password <name>`, which sets the same PPP password and also detects when the
  connection carries kcc's own traffic). `kcc diagnostics` is now described as "Router
  diagnostics" in `--help`.
- **Storage partition check and format.** The `partition_check` and `partition_format`
  operations of the MCP tool `kcc_storage_write` (now `eject` only; an old operation is
  answered `invalid_arguments`), the CLI subcommands `kcc storage check` and
  `kcc storage format`, the hidden Web routes `POST /ui/r/{router}/system/storage/check`
  and `GET|POST .../storage/format`, and in `kcc-domain` the public
  `storage::{MaintenanceAction, MaintenanceRequest, plan_maintenance}`. They named
  `system partition check|format`, which no catalog has, so every call was refused.
- **Test-only and pass-through `kcc-domain` items.** `wifi::ns3_presence` and
  `wifi::Ns3Presence`, `InterfaceChangeError::is_fail_safe_unarmed`, `SafetyNet::commit`
  and `configuration::save` (callers use `ChangeSet::commit`/`save`), and the unused
  `router` argument of `interfaces::apply`. A management interface change no longer reads
  `show last-change` a second time after the workflow's own check, and a VPN credential
  write no longer downloads the running configuration a second time for the presence
  check the workflow already ran.
- **The test-only migration retry policy.** `kcc_migrate::apply::StopPolicy`
  (`ContinueOnNonCritical`), `ApplyOptions::stop_policy` and `PlannedLine::non_critical`
  (also the `non_critical` member of the plan JSON phases): no front end could select the
  retry, and a migration always stops at the first rejected line.

### Fixed

- **`kcc` commands fit Windows' 1 MiB main-thread stack again.** After the MCP settings
  change, `kcc preset apply` in a debug build overflowed it on Windows; the command
  dispatchers now box each command's future. Linux and macOS were not affected.
- **Migrations and presets no longer copy Entware settings.** The `opkg disk`, `opkg chroot`,
  `opkg dns-override`, `opkg initrc`, `opkg timezone` and `opkg object-group` lines are
  skipped as source hardware instead of being copied to the target.
- **An Entware time zone containing `//` (a URL) is refused.** The planner sent
  `opkg timezone https://...` to the router; it now refuses such a name as an invalid CLI
  token before any request, on the Web, in the CLI and over MCP, where the same check runs
  before the router is contacted.
- **`kcc_job_cancel` needs `Destructive` for Entware jobs, and a late cancellation says the
  command ran.** A role with only `Write` could mark a running `entware.ssh.*` or
  `entware.setup` job cancelled; it now gets `forbidden`. An Entware SSH job cancelled
  before its command is sent changes nothing; cancelled after, it ends `cancelled` with a
  message that the command ran to its end. Versions and log levels in `entware-ssh`
  results keep at most 128 characters and log messages 1024, with `"cut": true` on the
  item, so one oversized package no longer stops paging.

- **kcc can create its state on Windows.** Creating the state directory or any owner-only
  file failed with "The parameter is incorrect" (Windows error 87). The entry now gets the
  process user as owner and a protected DACL whose only ACE gives OWNER RIGHTS full access;
  nothing is inherited from the parent directory, and a directory passes its ACE on to the
  entries created inside it.
- **A migration cannot half-move a router defined in `kcc.toml`.** When the management
  phase moved such a router to another address, kcc kept the new URL only in memory
  (a reload brought the old one back) but already wrote the new password into the
  operator's `password_file`. kcc now refuses the move before writing anything and
  logs the `url` to set in `kcc.toml`.
- **The command explorer offers no Execute button for a background command that
  changes the router.** Such a command (`ussd send`, for one) was always refused when
  sent and audited as a validation failure; its detail page now says so and shows no
  button.
- **A new API key is shown even when the key table cannot be read again.** When the
  table refresh after creating an MCP API key failed, the Web UI answered an empty 500
  and the stored, working key was never shown. The dialog now shows the key once in an
  uncached response (never logged or audited), and the table keeps its old rows until
  the page is reloaded.
- **Storage failures on the administration, sign-in and account pages show the
  localized error page.** Users, roles, API keys, sign-in, sign-out, the own password
  change and the account language answered a storage failure with an empty 500; they now
  answer with the generic localized 500 page, like every other page.
- **A role form naming an unknown permission is refused with a field error.** The role
  dialog used to answer such a form with a bare text body; it now shows the form again
  with a localized permission error and stores nothing. The Roles page, the refusal
  messages and the CLI take the permission names from one list.

- **Save is refused while the fail-safe timer is armed.** The configuration page hid
  Save while the timer ran, but a direct `POST /ui/r/{router}/config/save` still saved and
  left the timer armed. It now sends nothing, answers that the changes must be kept or
  rolled back, and is audited `web.config_save` with outcome `armed`.
- **A backup store that cannot be read is reported.** Deleting a backup while the store
  could not be listed answered an unaudited 404 ("not found"); it now shows that the
  backups could not be read and is audited `failed`. A wizard run record that cannot be
  read while its index is built again, or when its apply ends, is logged as a warning
  instead of being dropped silently.
- **The wizards' Roll back confirms the typed router name as every other destructive
  dialog does.** With `confirm=yes` and no name typed the dialog no longer shows the
  name-mismatch error; a wrong name still shows it and nothing is sent.

- **A migrated realm-bound password with an encoded hash is sent as a plain password.**
  Replacing `user <name> password md5|nt ns3 <hash>` produced
  `user <name> password plain ns3 <password>`, which the target cannot decode; the
  migration and preset classifiers now share one replacement that writes the password as
  a plain word.

- **An FQDN group description can be set.** `kcc dns fqdn-group ... --description` and the
  MCP DNS tool were always refused (the group name was validated as an unknown field of
  `object-group fqdn description`); the description is now sent as
  `object-group fqdn <name> description "<text>"` on 5.x firmware. 4.3 documents no such
  command and still refuses it before anything is sent.
- **One unreadable firewall rule no longer blocks every firewall write.** The CLI and MCP
  firewall writes read back only the list they change, and keep a rule they do not model
  (for example `port gt 1024`) as an unstructured entry; before, such a rule in any list
  made every write fail, and an added rule was reported failed after it was sent.
- **VPN planners**: deleting through the VPN client path now reads the interface first and
  refuses a name that is not a VPN client type (WireGuard, OpenVPN, IPsec, L2TP, PPTP, SSTP,
  ZeroTier, OpenConnect, proxy), and a VPN client delete keeps the Destructive risk (the Destructive permission and
  confirmation now apply to it). WireGuard
  import errors name the line only: `UnknownField`, `Malformed` and `Duplicate` carry no field
  name or line text, so a mistyped key line never appears in an error, Debug output or log.
  WireGuard ASC accepts at most 16 values and quotes each value in the rendered line. The
  VPN server status reads the IPsec virtual IP per crypto-map name (`crypto map`), and
  `VpnServerStatus::ipsec_virtual_ip` is now a map from crypto-map name to its virtual-IP
  settings.
- **Clearing a connection-policy description works.** An empty description field on the
  Web page, MCP and CLI now sends `no ip policy <name> description` (no argument);
  before, the plan failed locally with an invalid-response error and nothing was sent.

- **Route removal is verified by the route's own command.** A removal succeeds when the
  exact `ip route` or `ipv6 route` line is gone from a fresh running configuration; the
  routing-table row count is no longer compared, so inactive routes and concurrent table
  changes no longer fail a removal. The broad-clear recovery now restores the static
  routes saved from the running configuration (interface-only and default routes
  included) instead of the routing table, restores every one before it reports the first
  failure, and reports a route the model cannot carry (`auto`, `reject`) as an invalid
  response after all others were restored.

- **A failed segment-creation step is rolled back too.** When a step's request reached
  the router and its read-back (or audit) failed, creation now removes that step with the
  earlier ones; a step the router refused, or that failed before it was sent, is not
  rolled back.

- **One malformed `kcc-segment:` description no longer hides every segment.** Segment
  discovery skips an ownership record it cannot decode (bad JSON, invalid values, or a
  context other than its VLAN) and logs a warning with the line number only.

- **DHCP pools are read only from their own block.** Indented lines of a later
  top-level block (`bind` under `ipv6 subnet`, `enable` under `crypto map`) no longer
  overwrite the last pool's interface or state, so the DHCP page and the static lease
  subnet check use the pool's real binding.

- **Client pseudonyms are complete, exact and bounded.** `[privacy] redact_clients_in_mcp`
  now also pseudonymizes client names (`name`, `hostname`, `host`, `fqdn`, `alias` inside a
  client object), replaces MAC, IPv4 and IPv6 addresses found inside any free-text string,
  and applies the same pseudonymizer to progress notifications of running tools. An
  identifying key is matched by whole word (`ip`, `ip_address`, `ipAddress`, `mac`,
  `hostname`, `address`), no longer by the letters "ip": `description`, `script` and `tip`
  keep their values. Pseudonyms, in MCP results and in the per-client metrics labels, are now
  `client-` plus 16 hex digits of a keyed hash with a random per-process key (before:
  `client-N` from a map that grew with every client seen). They are stable only while one
  kcc process runs and change with every start; the metrics pseudonym of a MAC also differs
  per router.
- **MCP results keep their codes when they are cut to `max_result_bytes`.** A result over the
  budget used to be replaced by `{"truncated": true, "next_cursor": "1"}`, which dropped the
  error code, the fail-safe message and the unsaved/persists flags of a failed write. Now
  `error`, `message`, `field`, `unsaved`, `persists_immediately`, `audit_pending`,
  `request_id`, `applied`, `rebooting`, `factory_reset`, `job_id` and `status` are kept, the
  largest array is cut to the items that fit, and `truncated` is `true`. `next_cursor` is the
  offset of the first item not returned, and only for a tool that has a `cursor` input (it is
  absent when no item fits and for every other tool). A kept payload that alone exceeds the
  budget is still refused with `internal`.
- **The MCP `fields` argument is applied.** `kcc_routers_list`, `kcc_catalog_search` and
  `kcc_rci_read` keep only the requested members of every object item of the result's
  arrays (the router `statuses` of `kcc_rci_read` are kept whole); an unknown name is absent
  and masked or pseudonymized values stay masked. Before, the argument was validated and
  ignored.
- **MCP `limit` is clamped to 1..=100** for `kcc_routers_list` and `kcc_catalog_search`, like
  the migration tools. `limit: 0` used to return no items and, for `kcc_catalog_search`, a
  `next_cursor` equal to the current cursor.
- **The `confirm` input of the curated MCP write tools is documented truthfully**:
  "required when the change touches management" (or is destructive), one text for the
  routing, policy, NAT, firewall, client, DHCP, segment and DNS tools (and every other
  curated write tool). Before, those tools called it "unused". `kcc_firewall_write` no longer
  lists the `index` and `description` inputs: the tool never accepted them and answers
  `invalid_arguments` as before when they are sent.

- **Tab-indented configuration text is refused instead of being flattened.** Leading
  whitespace other than spaces is an invalid-indentation parse error naming the line;
  space indentation reads as before.
- **A show read the router serves only by POST keeps its query.** When a router refuses
  GET for a show resource (404 or 405), kcc reads it by POST with the query parameters as
  the body; before, the POST was sent empty, so a filtered read (for example one
  interface's statistics) returned the unfiltered answer, and every later read of that
  resource ignored its query. A 404 for one query no longer moves the whole resource to POST.

- **Router session cookies are refreshed only from answers that may refresh them.** A 401
  no longer installs the cookie it carries (which skipped the next sign-in and failed the
  replay), an answer to a request sent with an older cookie no longer replaces a newer
  sign-in, and a malformed refresh of the session cookie, or an unrelated cookie that is not
  plain ASCII, no longer turns a change the router applied into an error.
- **Concurrent HTTP digest requests keep one nonce count.** Requests challenged with the
  same nonce at once continue one count instead of each restarting it.
- **File, lock and sealing work no longer runs on the async workers.** The automatic
  pre-change backup, router profile and password writes, job records (start, end and the
  startup recovery), every file of the Web migration and preset wizards, and the preset
  store behind the Web pages and the MCP preset tools now run on Tokio's blocking pool,
  so a slow disk or a lock held by the CLI no longer stalls other Web, MCP and polling
  work. A request dropped while such a write runs no longer interrupts it: the write
  completes.
- **One unreadable preset no longer hides the others.** The preset list skips and logs
  (file name only) every record it cannot read, open or parse, I/O errors included; only
  an unreadable presets directory fails the list.
- **Finish outcomes tell when the recovery timer is still armed.** A migration or preset
  commit or keep-unsaved that finds the target changed since verification, or cannot
  detect the target, now fails as `FinishFailed` (timer still armed; MCP
  `management_outcome_unknown_fail_safe_armed`) instead of `Drift` or `Unreachable`
  with the timer reported off, and so does a rollback that cannot detect the target.
- **A router-mode save sends the fail-safe commit alone.** The commit already saves the
  startup configuration; the second `system configuration save` after it is gone, so a
  refused second save can no longer report a saved configuration as "committed but not
  saved".
- **An audit writer failure after a failed recovery arm is reported** as the bracket's
  failure instead of being dropped.
- **Router sessions are reused and ended.** A profile with a read-only login signs in once
  and keeps that session across polling rounds (it used to open a new session, and run the
  ndw4 key derivation, on every poll and never sign out); the session is replaced when
  the profile changes and signed out when `kcc serve` or `kcc mcp stdio` stops. A
  background operation (for example a log read) reuses the main client's derived keys,
  signs its own session out when it finishes or its handle is dropped, and puts the
  router's process id into its request as an encoded query value. A cancelled background
  operation now returns the new `RciError::Cancelled` instead of `RciError::Timeout`
  (a deadline still returns `Timeout`). A subscriber that joins just as an idle router
  poller exits now still gets data.

- **Retention survives an unreadable backup file.** A malformed or unreadable `.txt` file in
  a router's backup directory used to make listing and pruning fail for that router for good.
  Such a file is now skipped (it is never moved or deleted), logged once per scan with its
  file name, and counted separately by `BackupStore::listing`; pruning keeps working.
- **Jobs leave no lock files behind.** Each job used to leave `job-<id>.lock` and
  `job-owner-<id>.lock` in the state directory for good. The per-record lock is gone (the
  ownership lock already serializes writers) and the ownership lock file is removed with
  the finished record when it is pruned.
- **A lost final job record is logged.** A failed final write of a job record is logged
  with its error kind instead of being dropped silently.
- **Write jobs need a router by construction.** `JobRunner::start` takes a `JobTarget`
  (`Read(Option<router>)` or `Write(router)`), so a write job without a router can no longer
  be started.
- **A recovery timer's disarm, keep-alive and rollback are always sent.** They no longer
  run the conflict check and the automatic backup of a configuration change (they still
  need the change's permission and router scope). Before, a change by another client during a
  management change, or a failed backup, kept the disarm from being sent: the timer then
  fired and discarded all unsaved changes. A management change whose preflight is refused
  before its arm now sends nothing and reports that nothing was applied, instead of "the
  router may still be counting down".
- **Wizard Apply and sessions.** An Apply whose request ends (the browser went away, the
  request budget ran out) before its job starts no longer keeps the router claimed until
  kcc restarts: the target is read first and reserved only right before the job starts.
  A wizard run's in-memory session is created only after the run's owner is checked, and
  is never forgotten while a request, its turn or its apply uses it, so other users' visits
  can no longer break one-request-at-a-time on a run or lose an apply's result.
- **MCP migration finish no longer holds every migration.** A commit or rollback waiting on
  its router (a reboot wait included) locks only its own record; other migrations' plans,
  applies and reports go on.

- **Every successful or partial action is audited, with the request id the client got.**
  - MCP `kcc_backup_create`, `kcc_preset_capture`, `kcc_preset_delete`, `kcc_job_cancel`
    and the diagnostic start of `kcc_diagnostics_write` now append a `success` entry
    (action `mcp.<tool>`, the same action as the tool's failures; params hold only ids
    such as the preset id and groups or the job id). Their result carries
    `"audit_pending": true` while the entry is still queued behind another process's
    append lock.
  - MCP `kcc_system_write` (`reboot`, `factory_reset`), the credential operations of
    `kcc_vpn_clients_write` and `kcc_vpn_servers_write` (`ike_psk`, `ipsec_psk`,
    `ppp_password`, `profile_psk`, `profile_xauth`) and `kcc_segments_write` now report
    `"audit_pending": true` like every other write. `kcc_domain::vpn_clients::secrets::apply`
    and `kcc_domain::vpn_servers::secrets::apply_ike_psk` return the change's
    `CliChangeResult` (with its audit receipt) instead of `()`; `ChangeSet::queued_audit`
    returns the handles of a set's entries still queued.
  - Every MCP tool call now runs in an `mcp_tool` tracing span with fields `request_id`
    and `tool`, so a logged failure cause carries the `request_id` the client receives,
    and the workflow entries of the call's change set carry that id too (`mcp-...`
    instead of the set's own `change-...`).
  - A change of several CLI lines (`ChangeSet::apply_cli`, behind the curated writes of
    every front end) whose later line the router refuses now writes its
    `router.change_cli` entry with outcome
    `partially_applied_unsaved` or `partially_applied_persisted` and params
    `{"error": "router_rejected", "succeeded": n, "failed": m}`, like a partly refused
    root batch; it used to record nothing of the lines already applied.
  - A Web migration or preset finish the router carried out (commit, keep, rollback) is
    audited before its record is saved, so the `web.migrate_commit`/`web.preset_save`
    entry stays when the save fails (HTTP 500). A finish with no apply waiting for it
    (HTTP 409) is audited as `refused` with `reason: "conflict"`, and one refused for
    having no server owner (HTTP 500) as `failed` with `error: "internal"`. A request on a
    run that names a router outside the user's `Migrate` scope (HTTP 403) is audited as
    `web.migrate_run` or `web.preset_run` with outcome `forbidden`, the run id as target
    and the refused router.
  - The CLI audits the permission and scope refusals of `kcc backup list|get|diff|delete`
    and `kcc router add|edit|remove|test` as `cli.refused` with outcome `forbidden`, like
    refused router commands (exit 10 as before).
- **Audit waits are bounded, and nothing waits for room in the audit queue.** Once 128
  audit entries were queued behind another process's append lock, every further action
  waited without limit for room: a management change inside its recovery bracket never
  reached its disarm, and a Web sign-in hung despite its 5 s bound. The queue to the
  audit writer is now unbounded, so queuing never waits and no entry is dropped (while the
  lock is held the queue grows in memory). The Web sign-in, sign-out and password change
  take one of 128 queue slots within their own wait instead; **a sign-in whose entry finds
  no slot within 5 s is now refused (HTTP 500, no session)** rather than signed in
  without an entry, and a failed sign-in, sign-out or password change answers HTTP 500
  after 30 s, as it did when its entry could not be written.
- **A torn audit line no longer stops kcc.** A crash or a full disk in the middle of an
  audit append left a last line without its newline, after which every append failed,
  the audit writer stopped and `kcc serve` and every audited CLI command refused to start
  until `audit.jsonl` was edited by hand. The incomplete line is now moved to
  `audit.jsonl.torn-<unix-ts>` in the state directory (owner-only, the bytes unchanged;
  `-2`, `-3`... are added when the name is taken) when the writer starts or before its
  next append, a warning is logged and a new `audit.repair` entry (actor `system`,
  outcome `success`, params `file` and `bytes`, never the content) continues the chain.
  `kcc audit verify` and the Web audit page skip an unterminated last line of the active
  file. A complete line that does not verify is still refused as tampering.
- **Audit appends no longer re-read the retained log.** Each append used to parse and
  re-hash every retained entry under the cross-process lock, so its cost grew with up to
  a year of log. It now reads only the last line of the newest file and checks that
  entry's own hash; the whole chain is still verified when a writer starts, by
  `kcc audit verify` and on the Web audit page.
- **A change whose existence check cannot read the router no longer takes the object as
  absent.** "Add account" used to go ahead (and could rewrite an existing account) when
  the router's account list could not be read; component install or removal, the storage
  Eject, Check and Format actions, dropping the KeenDNS name and the router-account tag
  and delete dialogs answered "not found". Each now answers that the router did not
  answer, audited as `unreachable`, and sends nothing.
- **A failed Web sign-in shows its error.** A wrong password or a locked account used to
  answer 401, which the page never displays, so the form stayed as it was with no
  message. The refused sign-in now answers 422 with the same uniform "invalid username
  or password" text, in the sign-in page's language (it used the server's default
  language). The "UTC" after times and the parentheses around the "(you)" marker of the
  accounts table are now part of the translated messages.
- **The Web router form's Test connection honours the sign-in mode.** It used the default
  mode whatever the form said and never used a typed API token (on the add form in mode
  token it answered with the id or password error). It now signs in with the selected
  mode and the typed password or token, and nothing is stored.
- **Test connection no longer shows a server file path.** A credential file other users
  can read gets the chmod hint without the path (new Web message
  `web-router-error-permissions`); the path is logged at warn level on the server.
- **A failed router edit no longer leaves new credentials sealed for the old profile.**
  The Web router form and `kcc router edit` used to seal the new password, token or
  read-only password before storing the changed profile, with no way back: a refused or
  failed update (for example a mistyped `--url http://host/ui`, a router deleted
  meanwhile, or a state write error) left the old profile signing in with the new
  secret. The profile is now validated before anything is sealed, and when the update
  fails every previous sealed record is put back byte for byte. `kcc router edit
  --url` also checks the new address against the outbound policy first, like
  `router add`.
- **`KCC_PASSWORD` fills one credential per command.** `kcc router add` and
  `kcc router edit` used to seal the same `KCC_PASSWORD` value as the password and the
  read-only password when both had no file; such a command is now refused with exit 2
  (`cli-router-password-env-shared`) and seals nothing. Give the other secrets with
  `--password-file`, `--token-file` or `--read-password-file`.
- **Clearing a firewall rule's description or schedule no longer enables the rule.**
  An empty description or "no schedule" in the Web dialogs sends
  `no access-list <list> rule <index> description` (or `schedule`); it used to send
  `no access-list <list> rule <index> disable`, which turned a disabled rule back on.
  Saving either dialog with the value the rule already has sends nothing and is audited
  `unchanged` instead of `success`.
- **Audit waits are bounded and keep their entries**: an audit entry waiting on another
  process's append lock is no longer dropped after about 25 s; the writer keeps it and
  writes it, in order, once the lock is free. A change the router applied whose entry is
  still queued after the bounded wait (30 s; 20 s after the disarm of a management
  change) is reported as done instead of failed: the CLI exits 0 with the
  `audit-entry-pending` note and `"audit_pending": true` in its `--json` document, MCP
  write results carry `"audit_pending": true` (the key is absent otherwise), and the
  Web shows the note as its success toast. A management change's recovery bracket sends
  its disarm without waiting for any audit entry. A Web sign-in waits at most 5 s for its
  entry. `kcc serve` and `kcc mcp stdio` give the writer 5 s at exit and log the count
  of entries still queued.
- `[[routers]] auth` now selects the sign-in scheme (`ndw2`, `ndw4`, `digest`,
  `token`) instead of being ignored, and `token_file` profiles connect with the token
  instead of being refused at startup. Stored router profiles keep their file format.
- **A busy router refuses a CLI apply before a job starts**: `kcc migrate apply`,
  `kcc preset apply` and `kcc copy` onto a router whose write lease another process
  holds exit 5 with the router-busy message, audit `cli.refused` with outcome `refused`
  and `reason: "router_busy"`, and leave no job record. They used to announce a run,
  stop it with "Migration stopped", exit 1 without an audit entry and leave a run id
  that could be finished.
- `[web] login_max_failures` now sets the lockout threshold (it was ignored and the
  limit was always 5). Router names in `kcc.toml` (`[[routers]] name`, `[logs] routers`)
  follow the registry's rule, 1 to 32 characters from `a-z`, `0-9` and `-`.
- A stale job no longer stops startup: recovery of an interrupted job bounds its router
  probe at 5 s, records the job as interrupted in the audit log and goes on, and the
  unread recovery notices are gone.
- The label that names who holds a router's lease is released as soon as the change set
  is dropped, so a "router busy" message cannot name a holder that has already finished.
- Bridge membership in a migration is decided from the final plan: a member the target
  cannot build gets no `include` line, and the wizard review and the plan agree after
  lines are excluded. Preset options accept numeric switch-port sources
  (`interface 1`). The migration and preset previews offer no Apply when nothing would be
  sent.
- A recovery bracket never leaves a timer armed without saying so: a migration or
  component install that fails after the arm disarms it or reports it, and a refused
  arm whose disarm was accepted says nothing was applied and the timer is off.
- **Migration and preset mappings reach secret lines and access points**: a line that
  carries an encrypted (`ns3`) secret or a WireGuard private key now follows the
  interface, port and radio mappings like its sibling lines (it used to go to the
  source-named interface) and is reported `remap` when a mapping changed it; such a line
  is also checked for a scalar conflict, so replacing a different secret on the target
  blocks until you choose to overwrite it. A radio mapping `WifiMaster<n>` ->
  `WifiMaster<m>` now also moves that radio's access points
  (`WifiMaster<n>/AccessPoint<k>` -> `WifiMaster<m>/AccessPoint<k>`) in migrations and
  presets; an exact access-point mapping still wins.
- **Migrations and presets change kcc's own login password safely**: the management
  phase reconnects with the router account's current password until the line that sets
  its new password has run, then with the new one; a cross-model migration that moves the
  management address first, or sets another user's password first, used to reconnect
  with a password the router did not have yet and was rolled back by the timer. A line
  that sets that account's password (`plain`, `md5` or `nt`) is a management line in
  migrations and presets too and needs the new password (a password typed for that
  account is used): a preset or same-realm hash copy without one is refused with
  `PasswordRequired` before any write instead of failing and being rolled back. A line
  that removes that password is refused. The target inventory records that login
  (`TargetInventory::login`).
- **Changes that can cut kcc off are classified as management changes.** The MTU,
  identity, PPP password, "connect via" and default-route settings of the internet
  connection kcc's own connection runs over now ask for the fail-safe confirmation on
  every surface (the Web's PPP password dialog confirms it with its own Apply) and run
  inside the router's recovery timer; they used to run as plain writes with no timer, so
  a wrong value left kcc cut off until the router was power-cycled. Management detection
  compares the router's addresses with the address kcc's connection is pinned to instead
  of looking the router's host name up again (a blocking lookup that could fail or answer
  differently), and a bridge, or a member of one, whose evidence cannot decide is now a
  management interface for every bridge, not only `Bridge0`.
- **kcc refuses to change the listener it reaches the router through**: moving the HTTP
  port of a router whose kcc URL is `http://`, turning on the HTTP-to-HTTPS redirect for
  it, and turning HTTPS off or moving its port for an `https://` URL (`kcc services port
  http`, `kcc services https off|port|redirect`, MCP `kcc_services_write`) are refused
  before anything is sent: the CLI exits 10 explaining it (`cli-listener-in-use`), MCP
  answers `forbidden`. They used to be sent and always rolled back by the fail-safe timer,
  with every other unsaved change. Change the listener on the router, then the router's
  URL in kcc.
- **Diagnostics ask the router for progress every 500 ms**, not every 10 ms, so a running
  ping or traceroute no longer loads the router.
- **Viewers of a router's log page share one reader**: without a log collector, any
  number of open log streams of one router cost the router one `show log` read every
  5 seconds (they used to read it once per viewer); the reader stops when the last
  viewer leaves.
- **A flood of explorer downloads or jobs no longer evicts other users' results**: the
  kept large responses (8) and job answers (32) are bounded per user, a user over the
  bound loses their own oldest, and a running job's answer is never evicted.
- **Page views do less work**: the backups table takes each size from the stored record
  instead of decrypting every backup (`BackupInfo` gains `size`; the file format is
  unchanged), tables sort each row's key once, and the configuration comparison runs off
  the async workers.
- **The migration review no longer takes quadratic time** in the number of form fields
  it submits.

- **Log forwarding is at-least-once while kcc runs, as documented.** A connection error,
  reset or timeout of a log sink is retried like HTTP 429 and 5xx (same backoff, delays
  capped at 60 seconds); it used to drop the batch as permanent. Both sink clients now give
  up a connection after 5 seconds and a request after 30, and an Elasticsearch Bulk reply
  is read up to 8 MiB (a longer one counts as malformed).
- **Records lost at exit are counted.** Records still undelivered when the 10-second flush
  at shutdown ends, in flight or queued, are counted in
  `kcc_log_records_dropped_total{reason="shutdown"}`; a retry wait or a stuck request no
  longer outlives the flush.
- **One malformed router log record no longer stops forwarding** for its router: the
  record is skipped and counted once in
  `kcc_log_records_dropped_total{sink="collector",reason="parse"}`, and the others are
  forwarded.
- **Log collectors stop together.** Every collector's wait between reads ends on shutdown,
  and all collectors are stopped at once, so `kcc serve` no longer waits out a stream
  interval (5 s) or a poll interval (30 s) per router.
- **Batch selection for a log sink measures each record once** and outside the queue lock,
  instead of re-encoding the growing batch for every record while relays wait on the lock.
- **Web dialogs show an error when the router read fails** instead of a form filled in
  from nothing: the security level no longer opens on Private, the address dialog no
  longer opens on DHCP, and the internet, Wi-Fi, route, policy, firewall and port
  forwarding dialogs no longer offer empty choices. Changes checked against the router
  (Add connection, Add route, the policy actions and the dialogs that read their
  choices) stop with the same error, audited `unreachable`, and send nothing; a policy
  change whose policies cannot be read is audited `unreachable`, no longer `gone`.
- **Add connection no longer creates over an existing interface** when the router's
  interface list cannot be read; with the list read, an existing name is refused as
  before.
- **Add route sends the canonical route the router stores**: the IPv4 network without
  host bits (`198.51.100.7` with `255.255.255.0` is `198.51.100.0`), the IPv6 prefix and
  every gateway in canonical form (`2001:DB8:7::1/64` is `2001:db8:7::/64`). The read-back
  compares the route the router stores, and a route it already has is refused as a
  duplicate whatever its spelling.

- **Wizard errors are no longer mistaken for something else.** A migration whose typed
  passwords cannot be opened answered its inputs and preview as if no password had been
  typed, and its apply was audited `refused`; these now answer an internal error, and
  the apply is audited `web.migrate_apply` `failed`. A preset whose settings cannot be
  read when they are revealed was audited `forbidden` with a 403; it is now audited
  `failed` with an internal error (a preset deleted meanwhile answers 404). An apply whose
  files cannot be written, or whose job cannot be admitted for another reason than a busy
  router, is audited `failed` (it was not audited, or read as busy).
- **A bridge member the target lacks reads as target hardware.** The migration review
  showed "the target does not support this setting" for it; it now says it belongs to
  the source's hardware, as the report does.
- **`kcc mcp stdio` shuts down gracefully on SIGTERM and SIGINT.** A signal killed the
  process at once, in the middle of a management change: the disarm was never sent and
  queued audit entries were lost. It now stops reading stdin, waits (at most 10 s) for
  open change brackets, drains jobs, flushes the audit log and exits 0, as `kcc serve`
  does. SIGHUP is unchanged.
- **CLI messages are now translated.** The remaining English-only explanations of the
  command line (`--seconds`, `--from`, `--user-password`, IPv4-only route options, an
  oversized WireGuard file, a source without a firmware version, an unknown `[cli]` or
  stdio role, `healthcheck` and `tls self-signed` failures, and the start-up failures of
  `kcc serve` and `kcc mcp stdio`) are now shown in the output language. English text is
  unchanged. An unsupported `--lang` is now reported in the language of `KCC_LANG`,
  `LC_ALL` or `LANG` instead of always in English.
- **An MCP apply retried at once is admitted, and a busy target is a `conflict`.**
  `kcc_migration_apply` and `kcc_preset_apply` answered as soon as their job reported its
  verdict, while the job still held the target for a moment, so a retry right after a
  refusal (for example with `ack_documentation_tier`) could be refused as `internal`. Both
  tools now answer once the job has ended, and an apply whose job cannot be admitted
  because another write job runs on the target is refused as `conflict`, as the Web
  wizard reports it busy.

### Security

- **CLI lines outside the catalog are destructive changes.** A line the catalog cannot
  map, sent through the raw escape (`kcc_cli_parse`, the Web CLI console's "send
  unvalidated" box), used to be a management change. It is now destructive: besides
  `RawRci` and `ManageRouters` it needs the `Destructive` permission; over MCP also
  `[mcp] allow_destructive = true` and `confirm: true` (as before), and in the Web console
  the router name typed in the dialog instead of a plain confirmation. It still runs under
  the recovery timer.
- **Unknown field names no longer cost time in proportion to their length.** The "did
  you mean" suggestion for an unknown request field skips a name longer than every
  candidate by more than two characters (it cannot be within the suggestion distance), so
  a huge field name in an RCI request no longer builds an edit-distance table per sibling.

- **Live views end with their session.** The fleet, dashboard, router log, interface
  traffic, job and apply-progress streams were authorized only when they opened, so a
  stream left open kept sending router data after logout, after the account was
  disabled, deleted or given another role, after its role lost the router, and past the
  session's 12-hour limit. Each stream now checks its session before every event and at
  least every 5 seconds, ends when the session is gone or its role changed, and ends at
  the session's absolute expiry; the browser reconnects to a fresh stream if the session
  is still valid. The checks do not refresh the session's idle deadline.
- **kcc's own router accounts are protected fail-closed.** Changing the password of,
  removing a tag from or deleting the read-only polling login is now refused like the
  profile's login, on the Web UI, the CLI (exit 10, before connecting) and MCP
  (`forbidden`). When kcc cannot tell its own account (an API token profile with no
  login, or a router profile the Web UI cannot read), every password change, tag change
  and deletion of a router account is refused instead of allowed, and adding an account
  with a password is refused there too. Removing a tag from the profile's own login is
  refused as well (only `cli` of `admin` was before).
- **Logins no longer queue on `users.json` and no longer tell accounts apart by timing.**
  Every login attempt, an unknown name included, used to rewrite and sync `users.json`
  while holding its exclusive lock, with the Argon2id check inside the lock, so a stream
  of failed logins delayed every other login and account change. The password is now
  checked with no lock held, and the file is written only when an account's failure count
  or lockout changes (creating an account under a taken name no longer rewrites it either).
  Simultaneous failed logins each count once and lock the account at the same attempt as
  before. At most one Argon2id run per CPU goes on at a time (19 MiB each); the others
  wait. Disabled and locked accounts now run the same Argon2id work as a wrong password,
  so their answer is no faster than for an unknown name.
- **The privilege floor warns about GID 0 and logs what it kept.** A root group is still
  accepted (OpenShift runs with GID 0) but now produces a startup warning, and the
  applied floor (real UID, bounding set cleared or not, remaining bounding mask) is
  logged once after tracing starts instead of being discarded.
- **The session cookie is `Secure` and `__Host-` prefixed behind an HTTPS reverse proxy.**
  With listener TLS off and `[web] public_url` set to an `https` URL, the Web UI used to
  set the plain `kcc_session` cookie without `Secure` and send the plain CSP. Both now
  follow the same decision, made once in the configuration (listener TLS or an `https`
  `public_url`). The kit's own routes (`/mcp`, health, version) carry no `Cache-Control`;
  this is recorded as an open deviation.
- **Login-page sessions are bounded.** Every visit to the login page without a session
  created one more server-side session, without limit. Sessions before login now end
  after 5 minutes without use (or `[web] session_idle`, if shorter), and kcc holds at
  most 64 of them per client address and 10 000 in total; one more evicts the oldest.
  Signed-in sessions are never evicted.
- **Your own password change rotates your session.** `POST /ui/account/password` now
  moves the session to a new id and CSRF token and sets the new cookie, as the forced
  first-login change already did; the old id stops working and the account's other
  sessions still end. The browser reloads the account page (`/ui/account?saved=true`)
  instead of receiving it in the answer. A rotated session keeps its login time, so the
  forced first-login change no longer restarts the `session_absolute` limit.
- **One secret masker for every surface.** MCP results and the Web UI's raw answers
  recognize secret members by one rule (see `docs/PRIVACY.md`): MCP now also masks
  hyphenated and short names such as `private-key`, `obfs-key`, `preshare-key`,
  `community`, `key` and `pin`, and both replace a secret member whole even when it
  holds an object, such as `show interface`'s `{"password": {"ns3": ...}}`, which the Web
  used to show. The markers are unchanged: `<redacted>` on MCP and the CLI, `********`
  on the Web. The command explorer's form treats the same names as secret fields.
- **Raw router answers are redacted for roles without `RevealSecrets`.** The answers of
  MCP `kcc_rci_read`, `kcc_rci_batch` and `kcc_cli_parse`, of the Web command
  explorer, its jobs and the RCI and CLI consoles, and of `kcc show` and
  `kcc rci get|post|batch` used to carry the router's stored secrets, such as the
  `ns3` lines of `show running-config`, to any role with `Read`. Unless the role holds
  `RevealSecrets` on that router, every string of such an answer is now redacted as
  configuration text as well (`<redacted>` on MCP and the CLI, `********` on the Web); a
  string that cannot be read as configuration lines shows only the marker. With
  `RevealSecrets` the strings come as the router sent them, and explorer jobs now show
  their answer that way too. MCP keeps masking secret-named members for every role.
- Read batches of the RCI console, `kcc rci post|batch` and `kcc_rci_batch` send each
  item as validated instead of its printable copy with secret arguments replaced.
- **Configuration text redaction** (backup downloads and diffs on the Web, MCP and the
  CLI, the configuration page, stored lines, preset and migration reviews, anonymized
  fixtures) replaces the pre-shared key of `crypto ike key <name> <psk>` instead of the
  key name, the `preshared-key` and `xauth-password` of `crypto ipsec profile`, and
  every `ns3` payload in every command.
- Generic interface reads (`kcc interfaces list|show` and their `--json` documents)
  keep only which credentials an interface stores (`"authentication": {"password":
  true}`) and drop every `ns3` member that `show interface` returns.
- **Secret files must be owner-only.** On Unix kcc refuses to read a secret file that
  group or others can access (any bit of mode 077), the rule it already applied to the
  master key. It covers router `password_file`, `read_password_file` and `token_file`,
  CLI `--password-file`, `--current-password-file`, `--token-file` and
  `--read-password-file` input, WireGuard `.conf` imports, log sink `password_file`,
  `bearer_token_file` and `api_key_file`, and `[server] tls_key_path`. The refusal reads
  "`<path>` can be read by other users. Run chmod 600 `<path>` and try again."
  (`errors-secret-file-permissions`); a CLI command exits 3. Windows has no mode check.
- Every router credential kcc stores is sealed, including API tokens and read-only
  polling passwords (see the entries above).
- **Bounded login names in the audit log.** A Web sign-in whose username breaks the
  account name rule (1 to 64 bytes of `a-z`, `0-9`, `.`, `_`, `-`) is refused exactly like
  an unknown user and audited with the actor `<invalid-username>` instead of the submitted
  text. Every audit actor id is cut to 64 bytes, so failed logins can no longer grow
  `audit.jsonl` by up to 1 MiB each.
- **CLI key and account changes reach a running server.** `kcc serve` checks
  `api_keys.json` and `users.json` every 2 seconds and on `SIGHUP`: a key revoked with
  `kcc apikey revoke` is refused within about 2 seconds, and the Web sessions of an account
  disabled with `kcc user disable`, reset with `kcc user passwd`, deleted, or given
  another role in `users.json` end. They used to last until restart or session expiry,
  even after `SIGHUP`. A key's last-use record does not reload anything; an unreadable
  file keeps the last good state with a warning.
- **Router and log sink connections ignore proxy environment variables.** `HTTP_PROXY`,
  `HTTPS_PROXY`, `ALL_PROXY` (and their lowercase forms) used to send router requests
  and Loki/Elasticsearch deliveries through the named proxy, past the address the
  outbound policy checked and pinned. Every router and sink connection now goes straight
  to its destination.
- **More cloud endpoints are never admitted.** Besides `169.254.169.254`, the outbound
  policy now always refuses all of `169.254.169.0/24` and `169.254.170.0/24` (container
  and pod credential endpoints, cloud DNS and time servers) and `fd00:ec2::/64`, whatever
  `allowed_networks` says. `kcc router add|test` and the Web router form name such an
  address as a metadata address.
- **`kcc_rci::OutboundPolicy::default()` admits nothing** (no network, suffix or loopback),
  as the documentation always said; it used to admit the private ranges and the Keenetic
  and Netcraze cloud suffixes. kcc builds its policy from `[outbound]`, so the
  configuration behaves as before.
- **Private output files never follow symbolic links.** `kcc migrate plan --out`,
  `kcc migrate report --out` and `kcc migrate apply --report` used to write through the
  fixed temporary file `<out>.kcc-tmp`, following a symbolic link or reusing a file
  someone else created there. They now write a new owner-only temporary file with a
  random name in the output directory and rename it into place, and refuse (exit 1) an
  output path that is a symbolic link. Removing a legacy plaintext `<id>.password` file
  overwrites it only when it is a regular file; a symbolic link there is removed without
  touching the file it names.
- **Preset records are written like the rest of state.** A saved preset is written
  owner-only (0600 in a 0700 `presets` directory), synced and renamed into place; it used
  to follow the umask without a sync. `kcc preset list`, the Web presets page and MCP list
  skip a damaged or unreadable record with a warning naming its file instead of failing.
- **A preset capture never replaces a preset of another router scope.** Capturing under
  the id of a stored preset (MCP `kcc_preset_capture` derives it from the name, `kcc
  preset capture` uses the name) replaces it only for a caller holding `Migrate` on that
  preset's source router; a damaged record only for a role scoped to every router. Any
  other capture is refused and audited: MCP answers `forbidden`, the CLI exits 10. It used
  to overwrite the preset, so a key scoped to one router could destroy a preset of another.
  Reading, deleting, planning and applying a preset outside the caller's scope now answer
  exactly like a missing id (MCP `invalid_arguments` instead of `forbidden`, CLI exit 2
  instead of 10), and a file capture checks the CLI principal's router scope.
- **The master key no longer changes its directory's mode.** When `KCC_MASTER_KEY_FILE`
  names a new key in an existing directory (for example `$HOME`), that directory keeps its
  mode; only directories kcc creates for the key are made 0700. kcc used to change an
  existing parent to 0700, or fail to start when it did not own it.
- **Background jobs belong to the user who started them.** A diagnostic, an explorer
  background command or the component commit can be followed (its live stream) or
  stopped only by the user who started it, or by a role holding `ManageUsers` on the
  router; to anyone else its stream and Stop answer HTTP 404, exactly like a job that
  does not exist. Any reader of the router could watch or stop another user's job
  before. Job ids are now `job-` and 32 hex digits drawn from the operating system's
  random number generator instead of the time, the process id and a counter, so one's
  own job no longer reveals the ids of the others.
- **The CLI grants only roles the CLI principal covers, like the Web UI.** `kcc apikey
  create` and `kcc user add` (and `kcc admin init`) refuse a role whose permissions or
  routers the `[cli] role`, narrowed by `[cli] router_scope`, does not hold: exit 10,
  audited as `forbidden`, nothing stored. The check now lives in
  `kcc_app::api_keys::create_api_key` and `AccountStore::create`, which take the acting
  role and are shared by both surfaces. The CLI used to check only that the role
  existed. An unknown role is still reported as not found (exit 2), now after the
  password is read.
- **A role cannot be deleted while it is being granted.** Deleting a custom role counts
  its holders under the `users.json` and `api_keys.json` locks while it holds the
  `roles.json` lock, and creating an account or API key or changing an account's role
  holds the `roles.json` lock from its role check to its write. A `kcc apikey create` or
  `kcc user add` racing a role deletion in the Web UI could leave a key or account bound
  to a deleted role before.
- **Route-table router scope uses the decoded router id.** The Web UI's route table
  checked a role's router scope against the raw, percent-encoded path segment while the
  pages used the decoded id; both now use the decoded id (`/ui/r/%68ome/...` is `home`),
  and a segment that does not decode to UTF-8 is refused.
- **Wizard secrets do not outlive their run.** A migration kept its sealed source and
  typed passwords forever, and a run of a saved preset left before its last step kept its
  sealed passwords. Finishing a run of either wizard, the end of an apply nobody finishes
  (the router's recovery window) and a day without a change of the run now delete the
  run's sealed source, copied settings and passwords (the run's record and reports stay;
  a copy run's age is now its last change, not its start). Choosing the source or the
  target again deletes the typed passwords, which the presets wizard used to reuse
  silently. The migration's password fields are matched to their user by name: a form
  whose hidden user names do not match the page's users is refused.

### Upgrade notes

- **Sealed router credentials and account hashes of earlier builds are not readable.**
  Router credential records of schema 1 and web account password hashes written by an
  earlier build no longer open, and there is no upgrade path (kcc has no deployments).
  Backups, presets and migration runs are not affected.
- **Run `chmod 600` on every secret file** that `kcc.toml`, a CLI command or a log sink
  names before you upgrade, or kcc refuses it. The shipped Podman secrets are mounted
  0400 and pass; keep `mode=0400` (or 0600) on any further `Secret=` line.
- **New `kcc router add` and `kcc router edit` options**: `--auth`, `--token-file`,
  `--read-login`, `--read-password-file` (and on edit `--new-token`,
  `--new-read-password`, `--clear-read-login`). The password file you pass is input
  only: kcc seals it and you can delete the file. A router stored by an earlier version
  that still names an external password file keeps working and is warned about once.
- **Fix router names**: a `[[routers]] name` or `[logs] routers` entry with uppercase
  letters, dots or more than 32 characters now fails config validation; rename it.
- **Router `url` values in `kcc.toml` must be origins**: a `[[routers]] url` with a path,
  query or fragment now fails config validation; remove the extra part.
- **Copy the new Quadlet unit** (`StopTimeout=100`) when you deploy with Podman.
- **Machine consumers**: new MCP error codes `router_mode_unknown`,
  `management_not_sent_fail_safe_armed`, `management_saved_fail_safe_armed` and
  `migration_rollback_restarting`; write results carry `"audit_pending": true` when the
  change is applied and its audit entry is still queued; the audit outcome
  `fail_safe_armed` is gone (the entry is `failed` with `fail_safe_armed: true`);
  `router.profile_*` entries list `credentials` instead of `credentials_changed`;
  `kcc migrate apply` needs `--yes` without a terminal.

### Known limitations

See the Limitations section of [README.md](README.md). No firmware line has live
hardware evidence yet.

[Unreleased]: https://github.com/andrico21/keenetic-control-center/compare/1.0.0...master
[1.0.0]: https://github.com/andrico21/keenetic-control-center/releases/tag/1.0.0
