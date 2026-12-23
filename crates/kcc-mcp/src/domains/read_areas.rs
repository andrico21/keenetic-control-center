//! The area readers of `kcc_<area>_read`: the name, system, interface, NAT and network areas.

use kcc_domain::{
    RouterCtx, dhcp, dns, dyndns, firewall, interfaces, internet, keendns, mesh, nat, policies,
    routing, schedules, segments, storage, system, wan, wifi,
};
use serde_json::Value;

use super::{
    read::{Keys, ReadInput, json, name, with_keys},
    read_monitor,
    table::Area,
};
use crate::{McpFailure, support::errors::map_domain};

/// KeenDNS, DNS proxy and dynamic DNS reads.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
pub(super) async fn name_read(ctx: &RouterCtx, area: Area, op: &str) -> Result<Value, McpFailure> {
    match (area, op) {
        (Area::KeenDns, "access") => json(keendns::access::read_access(ctx).await),
        (Area::KeenDns, _) => json(keendns::read_status(ctx).await),
        (Area::Dns, "dns_proxy") => json(dns::read_dns_proxy(ctx).await),
        (Area::Dns, _) => json(dns::read_configuration(ctx).await),
        (Area::Dyndns, "profiles") => json(dyndns::read::profiles(ctx).await),
        (Area::Dyndns, "state") => json(dyndns::read::state(ctx).await),
        (Area::Dyndns, _) => json(dyndns::read::updaters(ctx).await),
        (
            Area::System
            | Area::Diagnostics
            | Area::Monitor
            | Area::Clients
            | Area::Dhcp
            | Area::Segments
            | Area::RouterUsers
            | Area::Routing
            | Area::Policies
            | Area::Nat
            | Area::Firewall
            | Area::Services
            | Area::Components
            | Area::Storage
            | Area::Schedules
            | Area::Logging
            | Area::VpnClients
            | Area::VpnServers
            | Area::Interfaces
            | Area::Wan
            | Area::Wifi
            | Area::Mesh
            | Area::Ntce
            | Area::Apps
            | Area::Nvox,
            _,
        ) => Err(McpFailure::InvalidArguments),
    }
}

/// System reads, including the merged internet, storage, and schedule reads.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
pub(super) async fn system_read(ctx: &RouterCtx, op: &str) -> Result<Value, McpFailure> {
    match op {
        "version" => json(system::read_version(ctx).await),
        "system" => json(system::read_system(ctx).await),
        "clock_date" => json(system::read_clock_date(ctx).await),
        "ntp_status" => json(system::read_ntp_status(ctx).await),
        "system_mode" => json(system::read_system_mode(ctx).await),
        "internet_status" => json(internet::read_status(ctx).await),
        "ping_check" => json(internet::read_ping_check(ctx).await),
        "storage_media" => json(storage::read_media(ctx).await),
        "storage_usb" => json(storage::read_usb(ctx).await),
        "caption" => json(system::caption::read(ctx).await),
        "performance" => json(system::performance::read(ctx).await),
        "conntrack" => json(system::conntrack::read(ctx).await),
        "indicators" => json(system::indicators::read(ctx).await),
        "usb_options" => json(system::usb::read(ctx).await),
        "lockout" => json(system::lockout::read(ctx).await),
        "backup" => json(system::backup::read(ctx).await),
        _ => json(schedules::read_schedules(ctx).await),
    }
}

/// Interface reads; `list` and `get` carry the WireGuard key values when `keys` shows them.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn interface_read(
    ctx: &RouterCtx,
    input: &ReadInput,
    keys: Keys,
) -> Result<Value, McpFailure> {
    match (input.op(), keys) {
        ("list", Keys::Shown) => json(with_keys(interfaces::read_interfaces_revealed(ctx).await)),
        ("list", Keys::Hidden) => json(interfaces::read_interfaces(ctx).await),
        ("get", Keys::Shown) => json(with_keys(
            interfaces::read_interface_revealed(ctx, &name(input)?).await,
        )),
        ("get", Keys::Hidden) => json(interfaces::read_interface(ctx, &name(input)?).await),
        ("statistics", Keys::Shown | Keys::Hidden) => json(interfaces::read_statistics(ctx).await),
        ("dsl_stats", Keys::Shown | Keys::Hidden) => {
            json(interfaces::dsl::read_stats(ctx, name(input)?.as_str()).await)
        }
        (_, Keys::Shown | Keys::Hidden) => json(interfaces::read_traffic_history(ctx).await),
    }
}

/// NAT reads; the connection tables read from row `start`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn nat_read(ctx: &RouterCtx, op: &str, start: usize) -> Result<Value, McpFailure> {
    match op {
        "forwards" => json(nat::read::running_forwards(ctx).await),
        "ipv6_pinholes" => json(nat::pinhole::read::rows(ctx).await),
        "interfaces" => json(nat::read::interfaces(ctx).await),
        "conntrack_ipv4" | "conntrack_ipv6" => {
            let family = if op == "conntrack_ipv4" {
                nat::conntrack::Family::Ipv4
            } else {
                nat::conntrack::Family::Ipv6
            };
            let page = nat::conntrack::read_page(ctx, family, start)
                .await
                .map_err(map_domain)?;
            Ok(serde_json::json!({
                "offset": page.offset,
                "total": page.total,
                "unread": page.unread,
                "rows": page.rows,
            }))
        }
        _ => {
            let page = nat::read::sessions_page(ctx, start)
                .await
                .map_err(map_domain)?;
            Ok(serde_json::json!({ "offset": page.offset, "total": page.total, "rows": page.rows }))
        }
    }
}

/// Firewall reads.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn firewall_read(ctx: &RouterCtx, op: &str) -> Result<Value, McpFailure> {
    match op {
        "access_lists" => json(firewall::read::access_lists(ctx).await),
        "ipv6_access_lists" => json(
            firewall::ipv6::read::listing(ctx)
                .await
                .map(|listing| listing.to_value()),
        ),
        "upnp_pinholes" => json(firewall::upnp_pinhole::read(ctx).await),
        _ => json(firewall::read::upnp_redirects(ctx).await),
    }
}

/// The routing table and the VRRP tracking reads.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn routing_read(ctx: &RouterCtx, op: &str) -> Result<Value, McpFailure> {
    match op {
        "ipv4_routes" => json(routing::read::ipv4_table(ctx).await),
        "tracking" => json(routing::tracking::read::tracking(ctx).await),
        _ => json(routing::read::ipv6_table(ctx).await),
    }
}

/// The connection policies and their routes by domain list.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn policy_read(ctx: &RouterCtx, op: &str) -> Result<Value, McpFailure> {
    match op {
        "dns_routes" => json(policies::dns_route::read::routes(ctx).await),
        _ => json(policies::read::policies(ctx).await),
    }
}

/// Internet connection reads.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn wan_read(ctx: &RouterCtx, op: &str) -> Result<Value, McpFailure> {
    match op {
        "host_uniq" => json(wan::host_uniq::read(ctx).await),
        "on_demand" => json(wan::on_demand::read(ctx).await),
        _ => json(wan::read_connections(ctx).await),
    }
}

/// Network-area reads; `sessions` reads from row `start`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
pub(super) async fn network_read(
    ctx: &RouterCtx,
    area: Area,
    input: &ReadInput,
    (start, keys): (usize, Keys),
) -> Result<Value, McpFailure> {
    match (area, input.op()) {
        (Area::Dhcp, "pools") => json(dhcp::read_pools(ctx).await),
        (Area::Dhcp, "static_leases") => json(dhcp::read_static_leases(ctx).await),
        (Area::Dhcp, "bindings") => json(dhcp::read_bindings(ctx).await),
        (Area::Dhcp, _) => json(dhcp::read_neighbours(ctx).await),
        (Area::Segments, "read_options") => json(segments::options::read_options(ctx).await),
        (Area::Segments, _) => json(segments::read_segments(ctx).await),
        (Area::Routing, routing_op) => routing_read(ctx, routing_op).await,
        (Area::Policies, policy_op) => policy_read(ctx, policy_op).await,
        (Area::Nat, _) => nat_read(ctx, input.op(), start).await,
        (Area::Firewall, _) => firewall_read(ctx, input.op()).await,
        (Area::Interfaces, _) => interface_read(ctx, input, keys).await,
        (Area::Wan, wan_op) => wan_read(ctx, wan_op).await,
        (Area::Wifi, "access_point") => json(wifi::read_access_point(ctx, &name(input)?).await),
        (Area::Wifi, "radios") => json(wifi::read_radios(ctx).await),
        (Area::Wifi, "networks") => json(wifi::networks::read(ctx).await),
        (Area::Wifi, "acl") => json(wifi::acl::read(ctx).await),
        (
            Area::Wifi,
            "channels" | "channel_utilization" | "spectrum" | "uplinks" | "uplink_wps",
        ) => read_monitor::wifi(ctx, input).await,
        (Area::Wifi, _) => json(wifi::read_stations(ctx).await),
        (Area::Mesh, "members") => json(mesh::read_members(ctx).await),
        (Area::Mesh, "associations") => json(mesh::read_associations(ctx).await),
        (Area::Mesh, "settings") => json(mesh::settings::read_settings(ctx).await),
        (Area::Mesh, _) => json(
            mesh::log::read_log(ctx, input.max_lines().unwrap_or(mesh::log::DEFAULT_LINES)).await,
        ),
        (
            Area::System
            | Area::Diagnostics
            | Area::Monitor
            | Area::Clients
            | Area::RouterUsers
            | Area::Services
            | Area::Components
            | Area::KeenDns
            | Area::Dns
            | Area::Dyndns
            | Area::VpnClients
            | Area::VpnServers
            | Area::Storage
            | Area::Schedules
            | Area::Logging
            | Area::Ntce
            | Area::Apps
            | Area::Nvox,
            _,
        ) => Err(McpFailure::InvalidArguments),
    }
}
