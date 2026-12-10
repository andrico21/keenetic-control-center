//! `kcc_<area>_read`: typed reads through the curated domain readers.

use kcc_app::permissions::Permission;
use kcc_domain::{
    DomainError, RouterCtx, clients, components, dhcp, diagnostics, dns, dyndns, firewall,
    interfaces, internet, keendns, mesh, nat, policies, router_users, routing, schedules, segments,
    services, storage, system, traffic_shape, vpn_clients, vpn_servers, wan, wifi,
};
use kcc_rci::ObjectName;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{read_ntce, read_page::paged, table::Area};
use crate::{
    KccMcp, McpFailure,
    support::{
        access::may_reveal,
        call::keys_shown,
        errors::map_domain,
        route::parse,
        validate::{parse_cursor, validate_fields},
    },
};

/// Arguments of every read tool; `op` is restricted per tool.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadInput {
    /// Router profile id.
    host: String,
    /// Read operation.
    op: String,
    /// Object name for `get` and `access_point`.
    #[serde(default)]
    name: Option<String>,
    /// Row offset for `sessions` and the `conntrack_*` reads.
    #[serde(default)]
    offset: Option<u32>,
    /// Log lines for `system_log` and the mesh `log`, 1 to 1000 (default 100).
    #[serde(default)]
    max_lines: Option<u32>,
    /// Decimal offset cursor of a list read: the `next_cursor` of the previous page (for
    /// `sessions`, the table row, in place of `offset`).
    #[serde(default)]
    cursor: Option<String>,
    /// Page size of a list read, at most 100 (50 when only `cursor` is given).
    #[serde(default)]
    limit: Option<u16>,
    /// Projected fields of the list items.
    #[serde(default)]
    fields: Option<Vec<String>>,
}

/// Read operations of `area`.
pub(crate) const fn read_ops(area: Area) -> &'static [&'static str] {
    match area {
        Area::System => &[
            "version",
            "system",
            "clock_date",
            "ntp_status",
            "system_mode",
            "internet_status",
            "ping_check",
            "storage_media",
            "storage_usb",
            "schedules",
            "caption",
            "performance",
            "conntrack",
            "indicators",
            "usb_options",
        ],
        Area::Diagnostics => &["system_log"],
        Area::Clients => &["list", "speed_limits"],
        Area::RouterUsers | Area::Policies | Area::Services => &["list"],
        Area::Dhcp => &["pools", "static_leases", "bindings", "neighbours"],
        Area::Segments => &["read_segments", "read_options"],
        Area::Routing => &["ipv4_routes", "ipv6_routes"],
        Area::Nat => &[
            "forwards",
            "interfaces",
            "sessions",
            "conntrack_ipv4",
            "conntrack_ipv6",
        ],
        Area::Firewall => &["access_lists", "upnp_redirects"],
        Area::Components => &["list", "pending"],
        Area::KeenDns => &["status", "access"],
        Area::Dns => &["dns_proxy", "running_configuration"],
        Area::Dyndns => &["profiles", "state", "updaters"],
        Area::VpnClients => &["interfaces"],
        Area::VpnServers => &["configuration"],
        Area::Interfaces => &["list", "get", "statistics", "traffic_history"],
        Area::Wan => &["connections"],
        Area::Wifi => &["access_point", "radios", "stations", "networks", "acl"],
        Area::Mesh => &["members", "associations", "settings", "log"],
        Area::Ntce => read_ntce::OPS,
        Area::Storage | Area::Schedules | Area::Logging => &[],
    }
}

/// Serializes one domain read.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
pub(super) fn json<T>(result: Result<T, DomainError>) -> Result<Value, McpFailure>
where
    T: Serialize,
{
    let value = result.map_err(map_domain)?;
    serde_json::to_value(value).map_err(|_error| McpFailure::Internal)
}

/// Parses the `name` selector.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn name(input: &ReadInput) -> Result<ObjectName, McpFailure> {
    input
        .name
        .as_deref()
        .ok_or(McpFailure::InvalidArguments)?
        .parse()
        .map_err(|_error| McpFailure::InvalidArguments)
}

/// Runs one read tool call.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only reads router state, but it may sign in first, and a sign-in dropped
// mid-way can leave an orphaned router session.
pub(crate) async fn read(
    server: &KccMcp,
    area: Area,
    arguments: Value,
) -> Result<Value, McpFailure> {
    let input: ReadInput = parse(arguments)?;
    if !read_ops(area).contains(&input.op.as_str()) {
        return Err(McpFailure::InvalidArguments);
    }
    if input
        .max_lines
        .is_some_and(|lines| !(1..=1000).contains(&lines))
    {
        return Err(McpFailure::InvalidArguments);
    }
    validate_fields(input.fields.as_deref())?;
    let cursor = input
        .cursor
        .as_deref()
        .map(|cursor| parse_cursor(Some(cursor)))
        .transpose()?;
    let start = match (cursor, input.offset) {
        (Some(_), Some(_)) => return Err(McpFailure::InvalidArguments),
        (Some(position), None) => position,
        (None, offset) => {
            usize::try_from(offset.unwrap_or(0)).map_err(|_error| McpFailure::InvalidArguments)?
        }
    };
    let (identity, host) = server.authorize_host(Permission::Read, input.host.clone())?;
    let keys = if may_reveal(&identity, &host) {
        Keys::Shown
    } else {
        Keys::Hidden
    };
    let ctx = server.router_ctx(&host).await?;
    let value = dispatch(&ctx, area, &input, (start, keys)).await?;
    paged(&input.op, value, input.cursor.as_deref(), input.limit)
}

/// Whether a read returns the WireGuard private and preshared key values, as the caller
/// holds `RevealSecrets` on the router or not.
#[derive(Clone, Copy)]
enum Keys {
    /// Only whether each key exists.
    Hidden,
    /// The key values, for the reads that carry them.
    Shown,
}

/// `read`, a read that returns key values, marked so that the shaping of the result keeps
/// them.
///
/// # Errors
///
/// Returns the read's own error.
fn with_keys<T>(read: Result<T, DomainError>) -> Result<T, DomainError> {
    if read.is_ok() {
        keys_shown();
    }
    read
}

/// Calls the curated reader of `area` and `input.op`; `sessions` reads from row `start`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn dispatch(
    ctx: &RouterCtx,
    area: Area,
    input: &ReadInput,
    (start, keys): (usize, Keys),
) -> Result<Value, McpFailure> {
    match area {
        Area::System => system_read(ctx, &input.op).await,
        Area::Diagnostics => {
            json(diagnostics::read_log(&ctx.client, input.max_lines.unwrap_or(100)).await)
        }
        Area::Clients if input.op == "speed_limits" => json(traffic_shape::read_shapes(ctx).await),
        Area::Clients => json(clients::read_clients(ctx).await),
        Area::RouterUsers => json(router_users::read_users(ctx).await),
        Area::Policies => json(policies::read::policies(ctx).await),
        Area::Services => json(services::read_services(ctx).await),
        Area::Components if input.op == "list" => json(components::read_components(ctx).await),
        Area::Components => json(components::read_pending(ctx).await),
        Area::KeenDns | Area::Dns | Area::Dyndns => name_read(ctx, area, &input.op).await,
        Area::VpnClients => match keys {
            Keys::Shown => json(with_keys(vpn_clients::read_clients_revealed(ctx).await)),
            Keys::Hidden => json(vpn_clients::read_clients(ctx).await),
        },
        Area::VpnServers => json(vpn_servers::read_servers(ctx).await),
        Area::Ntce => read_ntce::read(ctx, &input.op, input.limit, start).await,
        Area::Dhcp
        | Area::Segments
        | Area::Routing
        | Area::Nat
        | Area::Firewall
        | Area::Interfaces
        | Area::Wan
        | Area::Wifi
        | Area::Mesh => network_read(ctx, area, input, (start, keys)).await,
        Area::Storage | Area::Schedules | Area::Logging => Err(McpFailure::InvalidArguments),
    }
}

/// KeenDNS, DNS proxy and dynamic DNS reads.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn name_read(ctx: &RouterCtx, area: Area, op: &str) -> Result<Value, McpFailure> {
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
            | Area::Ntce,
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
async fn system_read(ctx: &RouterCtx, op: &str) -> Result<Value, McpFailure> {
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
    match (input.op.as_str(), keys) {
        ("list", Keys::Shown) => json(with_keys(interfaces::read_interfaces_revealed(ctx).await)),
        ("list", Keys::Hidden) => json(interfaces::read_interfaces(ctx).await),
        ("get", Keys::Shown) => json(with_keys(
            interfaces::read_interface_revealed(ctx, &name(input)?).await,
        )),
        ("get", Keys::Hidden) => json(interfaces::read_interface(ctx, &name(input)?).await),
        ("statistics", Keys::Shown | Keys::Hidden) => json(interfaces::read_statistics(ctx).await),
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

/// Network-area reads; `sessions` reads from row `start`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn network_read(
    ctx: &RouterCtx,
    area: Area,
    input: &ReadInput,
    (start, keys): (usize, Keys),
) -> Result<Value, McpFailure> {
    match (area, input.op.as_str()) {
        (Area::Dhcp, "pools") => json(dhcp::read_pools(ctx).await),
        (Area::Dhcp, "static_leases") => json(dhcp::read_static_leases(ctx).await),
        (Area::Dhcp, "bindings") => json(dhcp::read_bindings(ctx).await),
        (Area::Dhcp, _) => json(dhcp::read_neighbours(ctx).await),
        (Area::Segments, "read_options") => json(segments::options::read_options(ctx).await),
        (Area::Segments, _) => json(segments::read_segments(ctx).await),
        (Area::Routing, "ipv4_routes") => json(routing::read::ipv4_table(ctx).await),
        (Area::Routing, _) => json(routing::read::ipv6_table(ctx).await),
        (Area::Nat, _) => nat_read(ctx, &input.op, start).await,
        (Area::Firewall, "access_lists") => json(firewall::read::access_lists(ctx).await),
        (Area::Firewall, _) => json(firewall::read::upnp_redirects(ctx).await),
        (Area::Interfaces, _) => interface_read(ctx, input, keys).await,
        (Area::Wan, _) => json(wan::read_connections(ctx).await),
        (Area::Wifi, "access_point") => json(wifi::read_access_point(ctx, &name(input)?).await),
        (Area::Wifi, "radios") => json(wifi::read_radios(ctx).await),
        (Area::Wifi, "networks") => json(wifi::networks::read(ctx).await),
        (Area::Wifi, "acl") => json(wifi::acl::read(ctx).await),
        (Area::Wifi, _) => json(wifi::read_stations(ctx).await),
        (Area::Mesh, "members") => json(mesh::read_members(ctx).await),
        (Area::Mesh, "associations") => json(mesh::read_associations(ctx).await),
        (Area::Mesh, "settings") => json(mesh::settings::read_settings(ctx).await),
        (Area::Mesh, _) => json(
            mesh::log::read_log(ctx, input.max_lines.unwrap_or(mesh::log::DEFAULT_LINES)).await,
        ),
        (
            Area::System
            | Area::Diagnostics
            | Area::Clients
            | Area::RouterUsers
            | Area::Policies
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
            | Area::Ntce,
            _,
        ) => Err(McpFailure::InvalidArguments),
    }
}
