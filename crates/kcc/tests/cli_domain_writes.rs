//! Process-level acceptance tests of the domain write commands of the `kcc` CLI.
//!
//! Every test runs the built binary with a hermetic `HOME`, XDG directories, master key
//! and `USER=tester` against a fake router served from the test process, and reads the
//! change back with a fresh read.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests drive the built process and own temporary OS resources"
)]

#[path = "cli_domain_writes/admin.rs"]
mod admin;
#[path = "cli_domain_writes/ambiguous.rs"]
mod ambiguous;
#[path = "cli_domain_writes/apps_commands.rs"]
mod apps_commands;
#[path = "cli_domain_writes/apps_gate.rs"]
mod apps_gate;
#[path = "cli_domain_writes/charts.rs"]
mod charts;
#[path = "cli_domain_writes/coverage.rs"]
mod coverage;
#[path = "cli_domain_writes/ddns_acl.rs"]
mod ddns_acl;
#[path = "cli_domain_writes/ddns_guards.rs"]
mod ddns_guards;
#[path = "cli_domain_writes/diagnostics_gate.rs"]
mod diagnostics_gate;
#[path = "cli_domain_writes/dns.rs"]
mod dns;
#[path = "cli_domain_writes/dns_entries.rs"]
mod dns_entries;
#[path = "cli_domain_writes/exposed.rs"]
mod exposed;
#[path = "cli_domain_writes/gate.rs"]
mod gate;
#[path = "cli_domain_writes/hotspot_filter.rs"]
mod hotspot_filter;
#[path = "cli_domain_writes/ipv6.rs"]
mod ipv6;
#[path = "cli_domain_writes/item_removals.rs"]
mod item_removals;
#[path = "cli_domain_writes/jobs.rs"]
mod jobs;
#[path = "cli_domain_writes/keendns_access.rs"]
mod keendns_access;
#[path = "cli_domain_writes/keendns_proxy.rs"]
mod keendns_proxy;
#[path = "cli_domain_writes/lab.rs"]
mod lab;
#[path = "cli_domain_writes/lan.rs"]
mod lan;
#[path = "cli_domain_writes/link.rs"]
mod link;
#[path = "support/master_key.rs"]
mod master_key;
#[path = "cli_domain_writes/mesh_settings.rs"]
mod mesh_settings;
#[path = "cli_domain_writes/monitor.rs"]
mod monitor;
#[path = "cli_domain_writes/nat_collateral.rs"]
mod nat_collateral;
#[path = "cli_domain_writes/ntce_assigned.rs"]
mod ntce_assigned;
#[path = "cli_domain_writes/ntce_commands.rs"]
mod ntce_commands;
#[path = "cli_domain_writes/ntce_gate.rs"]
mod ntce_gate;
#[path = "cli_domain_writes/nvox_commands.rs"]
mod nvox_commands;
#[path = "cli_domain_writes/nvox_filter.rs"]
mod nvox_filter;
#[path = "cli_domain_writes/own_accounts.rs"]
mod own_accounts;
#[path = "cli_domain_writes/peer_ambiguity.rs"]
mod peer_ambiguity;
#[path = "cli_domain_writes/peer_management.rs"]
mod peer_management;
#[path = "cli_domain_writes/profile_import.rs"]
mod profile_import;
#[path = "cli_domain_writes/removals_left.rs"]
mod removals_left;
#[path = "cli_domain_writes/routes_nat.rs"]
mod routes_nat;
#[path = "cli_domain_writes/secrets.rs"]
mod secrets;
#[path = "cli_domain_writes/segment_options.rs"]
mod segment_options;
#[path = "support/spawning.rs"]
mod spawning;
#[path = "cli_domain_writes/speed_guards.rs"]
mod speed_guards;
#[path = "cli_domain_writes/speed_options.rs"]
mod speed_options;
#[path = "cli_domain_writes/speed_topology.rs"]
mod speed_topology;
#[path = "cli_domain_writes/storage_files.rs"]
mod storage_files;
#[path = "cli/support.rs"]
mod support;
#[path = "cli_domain_writes/surface_adds.rs"]
mod surface_adds;
#[path = "cli_domain_writes/system.rs"]
mod system;
#[path = "cli_domain_writes/system_floors.rs"]
mod system_floors;
#[path = "cli_domain_writes/system_options.rs"]
mod system_options;
#[path = "cli_domain_writes/system_security.rs"]
mod system_security;
#[path = "cli_domain_writes/tracking.rs"]
mod tracking;
#[path = "cli_domain_writes/tracking_gate.rs"]
mod tracking_gate;
#[path = "cli_domain_writes/tunnels.rs"]
mod tunnels;
#[path = "cli_domain_writes/uplinks.rs"]
mod uplinks;
#[path = "cli_domain_writes/wifi_network_add.rs"]
mod wifi_network_add;
#[path = "cli_domain_writes/wifi_networks.rs"]
mod wifi_networks;
#[path = "cli_domain_writes/wireguard_server.rs"]
mod wireguard_server;
