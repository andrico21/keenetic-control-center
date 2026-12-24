//! The domain tool inventory: a pure data table of tool names, toolsets, and descriptions.
// allow: SIZE_OK - pure data table, one row per registered domain tool.

use super::table::Area;

/// Read tools: area, name, toolset, description.
pub(crate) const READ_TOOLS: &[(Area, &str, &str, &str)] = &[
    (
        Area::System,
        "kcc_system_read",
        "core",
        "Read system identity, clock, NTP, mode, internet status, lockout policies, backup status, storage (media, USB, a directory listing, a file's text and permission rows) and schedules",
    ),
    (
        Area::Interfaces,
        "kcc_interfaces_read",
        "core",
        "Read interfaces, one interface, statistics or traffic history",
    ),
    (
        Area::Wifi,
        "kcc_wifi_read",
        "core",
        "Read Wi-Fi access points, radios, stations and networks, a radio's channels, channel utilization and spectrum, and the Wi-Fi uplink stations and their WPS status",
    ),
    (
        Area::Clients,
        "kcc_clients_read",
        "core",
        "Read connected and known clients, their speed limits and their traffic charts",
    ),
    (
        Area::Routing,
        "kcc_routing_read",
        "core",
        "Read the IPv4 and IPv6 routing tables and the VRRP tracking objects",
    ),
    (
        Area::Wan,
        "kcc_wan_read",
        "network-write",
        "Read internet connections",
    ),
    (
        Area::Ntce,
        "kcc_ntce_read",
        "network-write",
        "Read IntelliQoS, the traffic monitor, the application tables, the application filter profiles and assignments, and the keyword filter",
    ),
    (
        Area::Nvox,
        "kcc_nvox_read",
        "network-write",
        "Read the telephony configuration (DECT base, handsets, SIP lines, phone ports), the options this router offers, the service state, the incoming call filter of each SIP line, and a page of the call history or the phone book",
    ),
    (
        Area::Mesh,
        "kcc_mesh_read",
        "network-write",
        "Read mesh members, associations, settings and the transition log",
    ),
    (
        Area::Dhcp,
        "kcc_dhcp_read",
        "network-write",
        "Read DHCP pools, static leases, bindings and neighbours",
    ),
    (
        Area::Segments,
        "kcc_segments_read",
        "network-write",
        "Read network segments and their options",
    ),
    (
        Area::Policies,
        "kcc_policies_read",
        "network-write",
        "Read connection policies and their routes by domain list",
    ),
    (
        Area::Nat,
        "kcc_nat_read",
        "network-write",
        "Read port forwards, NAT interfaces, IPv6 pinholes, sessions and the connection tracking tables",
    ),
    (
        Area::Firewall,
        "kcc_firewall_read",
        "network-write",
        "Read IPv4 and IPv6 access lists, UPnP redirects and UPnP pinholes",
    ),
    (
        Area::VpnClients,
        "kcc_vpn_clients_read",
        "vpn",
        "Read VPN client tunnels",
    ),
    (
        Area::VpnServers,
        "kcc_vpn_servers_read",
        "vpn",
        "Read VPN server configuration",
    ),
    (
        Area::Dns,
        "kcc_dns_read",
        "dns",
        "Read DNS proxy state and configuration",
    ),
    (
        Area::KeenDns,
        "kcc_keendns_read",
        "dns",
        "Read KeenDNS state and the published web applications",
    ),
    (
        Area::Dyndns,
        "kcc_dyndns_read",
        "dns",
        "Read dynamic DNS profiles, how their updates went and the services the router can update",
    ),
    (
        Area::Diagnostics,
        "kcc_diagnostics_read",
        "system-admin",
        "Read the system log, the packet capture rules and status, an Ethernet port's last cable test and the router's self-test",
    ),
    (
        Area::RouterUsers,
        "kcc_router_users_read",
        "system-admin",
        "Read router login accounts",
    ),
    (
        Area::Services,
        "kcc_services_read",
        "system-admin",
        "Read router services",
    ),
    (
        Area::Apps,
        "kcc_apps_read",
        "system-admin",
        "Read file sharing and media: the SMB server and its shares, WebDAV, DLNA, the torrent client, udpxy, printers and the users that may use file sharing",
    ),
    (
        Area::Components,
        "kcc_components_read",
        "system-admin",
        "Read installed and pending components",
    ),
];

/// Write tools: area, name, toolset, description.
pub(crate) const WRITE_TOOLS: &[(Area, &str, &str, &str)] = &[
    (
        Area::Interfaces,
        "kcc_interfaces_write",
        "network-write",
        "Change interface state, description or security level",
    ),
    (
        Area::Wan,
        "kcc_wan_write",
        "network-write",
        "Create, delete or change internet connections",
    ),
    (
        Area::Wifi,
        "kcc_wifi_write",
        "network-write",
        "Change Wi-Fi access point, radio and network settings, add or remove a network, and connect, forget or start WPS on a Wi-Fi uplink station",
    ),
    (
        Area::Ntce,
        "kcc_ntce_write",
        "network-write",
        "Change IntelliQoS and the upstream rate limits, or add, change or remove application and keyword filter profiles and their assignments",
    ),
    (
        Area::Nvox,
        "kcc_nvox_write",
        "network-write",
        "Change telephony options (SIP lines, DECT base, phone ports, forwarding, dial rules, call history), add or remove a SIP line, add, edit or remove a number of a SIP line's incoming call filter, or clear the call history",
    ),
    (
        Area::Mesh,
        "kcc_mesh_write",
        "network-write",
        "Acquire, update, reboot or remove mesh members; set the backhaul, conditional broadcast and member channels",
    ),
    (
        Area::Clients,
        "kcc_clients_write",
        "network-write",
        "Register clients, change their access, policies and speed limits",
    ),
    (
        Area::Dhcp,
        "kcc_dhcp_write",
        "network-write",
        "Change or remove DHCP pools and static leases",
    ),
    (
        Area::Segments,
        "kcc_segments_write",
        "network-write",
        "Create or delete network segments and change their options and speed limits",
    ),
    (
        Area::Routing,
        "kcc_routing_write",
        "network-write",
        "Add or remove static routes and VRRP tracking objects, and attach them to a VRRP group",
    ),
    (
        Area::Policies,
        "kcc_policies_write",
        "network-write",
        "Change connection policies, including their routes by domain list",
    ),
    (
        Area::Nat,
        "kcc_nat_write",
        "network-write",
        "Add or remove port forwards, NAT interfaces and IPv6 pinholes",
    ),
    (
        Area::Firewall,
        "kcc_firewall_write",
        "network-write",
        "Change IPv4 and IPv6 access-list rules and bindings",
    ),
    (
        Area::VpnClients,
        "kcc_vpn_clients_write",
        "vpn",
        "Create and configure VPN client tunnels, or remove a WireGuard peer or one allowed address",
    ),
    (
        Area::VpnServers,
        "kcc_vpn_servers_write",
        "vpn",
        "Configure VPN servers",
    ),
    (
        Area::Dns,
        "kcc_dns_write",
        "dns",
        "Change DNS proxy settings",
    ),
    (
        Area::KeenDns,
        "kcc_keendns_write",
        "dns",
        "Change KeenDNS names, published web applications and remote access",
    ),
    (
        Area::Dyndns,
        "kcc_dyndns_write",
        "dns",
        "Create, change or remove dynamic DNS profiles; the profile password is never returned",
    ),
    (
        Area::System,
        "kcc_system_write",
        "system-admin",
        "Change system identity, clock and NTP, lockout policies and the backup password; write a backup image; reboot, factory reset or commit a restored backup",
    ),
    (
        Area::Monitor,
        "kcc_monitor_write",
        "system-admin",
        "Set the packet capture rule of an interface, start a bounded capture, reset it, or test an Ethernet port's cable",
    ),
    (
        Area::Diagnostics,
        "kcc_diagnostics_write",
        "system-admin",
        "Start a diagnostic job (ping, traceroute, arping, iperf3)",
    ),
    (
        Area::RouterUsers,
        "kcc_router_users_write",
        "system-admin",
        "Create, tag, set the password of or delete router accounts",
    ),
    (
        Area::Services,
        "kcc_services_write",
        "system-admin",
        "Change router services and management listeners",
    ),
    (
        Area::Apps,
        "kcc_apps_write",
        "system-admin",
        "Change file sharing and media: start or stop an application, switch an option, set a value, add or remove an SMB share or a DLNA directory",
    ),
    (
        Area::Components,
        "kcc_components_write",
        "system-admin",
        "Queue component changes, set auto-update, commit",
    ),
    (
        Area::Storage,
        "kcc_storage_write",
        "system-admin",
        "Eject storage media, or initialize one (swap and ext4) for Entware; make or remove a directory, erase or copy a file and set or remove a permission row of the file manager",
    ),
    (
        Area::Schedules,
        "kcc_schedules_write",
        "system-admin",
        "Create or remove schedules and their actions",
    ),
    (
        Area::Logging,
        "kcc_logging_write",
        "system-admin",
        "Change log servers, reduction and suppression; clear the log",
    ),
];
