//! `kcc_<area>_read`: typed reads through the curated domain readers.

use kcc_app::permissions::Permission;
use kcc_domain::{
    DomainError, RouterCtx, applications, components, diagnostics, monitor, policies, router_users,
    services, traffic_shape, vpn_clients, vpn_servers,
};
use kcc_rci::ObjectName;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{
    read_areas::{name_read, network_read, system_read},
    read_monitor, read_ntce, read_nvox,
    read_page::paged,
    table::Area,
};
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
    /// Series attribute of the monitor reads: `load` or `valid` (`channel_utilization`),
    /// `active`, `dfs`, `load`, `radar` or `valid` (`spectrum`), `rxbytes`, `rxspeed`,
    /// `txbytes` or `txspeed` (`traffic_summary`, `traffic_series`).
    #[serde(default)]
    attribute: Option<String>,
    /// Detail level of a monitor series: 0 to 11 for `traffic_series`, 0 to 3 for
    /// `channel_utilization` and `traffic_summary`, 0 to 2 for `spectrum` (the router's default
    /// when absent).
    #[serde(default)]
    detail: Option<u8>,
    /// Wi-Fi channel number of `spectrum`.
    #[serde(default)]
    channel: Option<u32>,
    /// Client MAC address of `traffic_series`.
    #[serde(default)]
    mac: Option<String>,
    /// How many clients `traffic_summary` asks for (at most 100 are kept).
    #[serde(default)]
    count: Option<u32>,
}

impl ReadInput {
    /// The read operation the call names.
    pub(super) fn op(&self) -> &str {
        &self.op
    }

    /// The series attribute the call names, when it names one.
    pub(super) fn attribute(&self) -> Option<&str> {
        self.attribute.as_deref()
    }

    /// The series detail level the call names, when it names one.
    pub(super) const fn detail(&self) -> Option<u8> {
        self.detail
    }

    /// The Wi-Fi channel the call names, when it names one.
    pub(super) const fn channel(&self) -> Option<u32> {
        self.channel
    }

    /// The client MAC address the call names, when it names one.
    pub(super) fn mac(&self) -> Option<&str> {
        self.mac.as_deref()
    }

    /// The client count the call names, when it names one.
    pub(super) const fn count(&self) -> Option<u32> {
        self.count
    }

    /// The log line count the call names, when it names one.
    pub(super) const fn max_lines(&self) -> Option<u32> {
        self.max_lines
    }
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
        Area::Diagnostics => &["system_log", "rules", "status", "self_test", "cable_result"],
        Area::Clients => &[
            "list",
            "speed_limits",
            "traffic_summary",
            "traffic_chart",
            "traffic_series",
        ],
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
            "ipv6_pinholes",
        ],
        Area::Firewall => &[
            "access_lists",
            "upnp_redirects",
            "ipv6_access_lists",
            "upnp_pinholes",
        ],
        Area::Components => &["list", "pending"],
        Area::KeenDns => &["status", "access"],
        Area::Dns => &["dns_proxy", "running_configuration"],
        Area::Dyndns => &["profiles", "state", "updaters"],
        Area::VpnClients => &["interfaces", "tunnels"],
        Area::VpnServers => &["configuration"],
        Area::Interfaces => &["list", "get", "statistics", "traffic_history"],
        Area::Wan => &["connections"],
        Area::Wifi => &[
            "access_point",
            "radios",
            "stations",
            "networks",
            "acl",
            "channels",
            "channel_utilization",
            "spectrum",
        ],
        Area::Mesh => &["members", "associations", "settings", "log"],
        Area::Ntce => read_ntce::OPS,
        Area::Apps => &["state"],
        Area::Nvox => read_nvox::OPS,
        Area::Storage | Area::Schedules | Area::Logging | Area::Monitor => &[],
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
pub(super) fn name(input: &ReadInput) -> Result<ObjectName, McpFailure> {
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
pub(super) enum Keys {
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
pub(super) fn with_keys<T>(read: Result<T, DomainError>) -> Result<T, DomainError> {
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
        Area::Diagnostics => diagnostics_read(ctx, input).await,
        Area::Clients if input.op == "speed_limits" => json(traffic_shape::read_shapes(ctx).await),
        Area::Clients => read_monitor::clients(ctx, input).await,
        Area::RouterUsers => json(router_users::read_users(ctx).await),
        Area::Policies => json(policies::read::policies(ctx).await),
        Area::Services => json(services::read_services(ctx).await),
        Area::Components if input.op == "list" => json(components::read_components(ctx).await),
        Area::Components => json(components::read_pending(ctx).await),
        Area::KeenDns | Area::Dns | Area::Dyndns => name_read(ctx, area, &input.op).await,
        Area::VpnClients if input.op == "tunnels" => json(vpn_clients::tunnel::read(ctx).await),
        Area::VpnClients => match keys {
            Keys::Shown => json(with_keys(vpn_clients::read_clients_revealed(ctx).await)),
            Keys::Hidden => json(vpn_clients::read_clients(ctx).await),
        },
        Area::VpnServers => json(vpn_servers::read_servers(ctx).await),
        Area::Ntce => read_ntce::read(ctx, &input.op, input.limit, start).await,
        Area::Apps => json(applications::read(ctx).await),
        Area::Nvox => read_nvox::read(ctx, &input.op, input.limit, start).await,
        Area::Dhcp
        | Area::Segments
        | Area::Routing
        | Area::Nat
        | Area::Firewall
        | Area::Interfaces
        | Area::Wan
        | Area::Wifi
        | Area::Mesh => network_read(ctx, area, input, (start, keys)).await,
        Area::Storage | Area::Schedules | Area::Logging | Area::Monitor => {
            Err(McpFailure::InvalidArguments)
        }
    }
}

/// The reads of the diagnostics tool: the log, then the packet capture, the cable result and
/// the self-test.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn diagnostics_read(ctx: &RouterCtx, input: &ReadInput) -> Result<Value, McpFailure> {
    if input.op == "system_log" {
        return json(diagnostics::read_log(&ctx.client, input.max_lines.unwrap_or(100)).await);
    }
    monitor_read(ctx, input).await
}

/// The packet capture, cable result and self-test reads.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only dispatches read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn monitor_read(ctx: &RouterCtx, input: &ReadInput) -> Result<Value, McpFailure> {
    match input.op.as_str() {
        "rules" => json(monitor::read::rules(ctx).await),
        "status" => json(monitor::read::status(ctx).await),
        "cable_result" => json(monitor::read::cable_result(ctx, name(input)?.as_str()).await),
        _ => json(monitor::read::self_test(ctx).await),
    }
}
