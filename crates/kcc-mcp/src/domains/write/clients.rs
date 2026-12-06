//! `kcc_clients_write` and `kcc_dhcp_write`.

use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    clients::{self, Access, PolicySelection},
    dhcp::{self, model::PoolConfig},
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use super::{
    common::{Opened, applied, apply, check_op, check_remove, ipv4, mac, needed, open, text},
    speed,
};
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{
        errors::{map_domain, map_workflow},
        route::parse,
    },
};

/// Client write operations.
pub(super) const CLIENT_OPS: &[&str] = &[
    "register",
    "remove",
    "access",
    "schedule",
    "policy",
    "priority",
    "default_policy",
    "interface_policy",
    "wake",
    "speed_limit",
    "unregistered_speed_limit",
];

/// DHCP write operations.
pub(super) const DHCP_OPS: &[&str] = &["pool", "static_lease"];

/// Arguments of `kcc_clients_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ClientInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a management change.
    #[serde(default)]
    confirm: bool,
    /// Client MAC address.
    #[serde(default)]
    mac: Option<String>,
    /// Client name, schedule, or policy name.
    #[serde(default)]
    value: Option<String>,
    /// Interface for `interface_policy`.
    #[serde(default)]
    interface: Option<String>,
    /// Access override: `true` permits, `false` denies.
    #[serde(default)]
    permit: Option<bool>,
    /// Client priority.
    #[serde(default)]
    priority: Option<u8>,
    /// Speed limit in kilobits per second for `speed_limit` and `unregistered_speed_limit`.
    #[serde(default)]
    rate: Option<u32>,
    /// Upload rate in kilobits per second of an asymmetric speed limit.
    #[serde(default)]
    upstream: Option<u32>,
    /// Schedule during which a client's speed limit holds.
    #[serde(default)]
    schedule: Option<String>,
    /// Removes the speed limit of `mac` (`speed_limit`) or of every unregistered client
    /// (`unregistered_speed_limit`) instead of setting it; the router must list it.
    #[serde(default)]
    remove: bool,
}

/// Arguments of `kcc_dhcp_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct DhcpInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a management change.
    #[serde(default)]
    confirm: bool,
    /// Pool name.
    #[serde(default)]
    name: Option<String>,
    /// First pool address, or the lease address for `static_lease`.
    #[serde(default)]
    begin: Option<String>,
    /// Last pool address.
    #[serde(default)]
    end: Option<String>,
    /// Bound interface.
    #[serde(default)]
    interface: Option<String>,
    /// Whether the pool is enabled.
    #[serde(default)]
    enabled: Option<bool>,
    /// Client MAC for `static_lease`.
    #[serde(default)]
    mac: Option<String>,
    /// Removes the `pool` named by `name`, or the `static_lease` of `mac`, instead of
    /// adding it; the router must list it.
    #[serde(default)]
    remove: bool,
}

/// Plans one client change.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only plans from read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn plan_client(
    ctx: &RouterCtx,
    input: &ClientInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let client_mac = || text(input.mac.as_deref());
    let selection = || -> Result<PolicySelection<'_>, McpFailure> {
        Ok(match (input.permit, input.value.as_deref()) {
            (Some(true), _) => PolicySelection::Access(Access::Permit),
            (Some(false), _) => PolicySelection::Access(Access::Deny),
            (None, value) => PolicySelection::Policy(text(value)?),
        })
    };
    let op = input.op.as_str();
    if matches!(op, "access" | "schedule" | "policy" | "priority") {
        let client = clients::read_client(ctx, client_mac()?)
            .await
            .map_err(map_domain)?
            .ok_or(McpFailure::InvalidArguments)?;
        let name = input.value.as_deref().unwrap_or_default();
        return Ok(match op {
            "access" => {
                let access = if needed(input.permit)? {
                    Access::Permit
                } else {
                    Access::Deny
                };
                clients::plan_access(ctx, &client, name, access)
            }
            "schedule" => {
                clients::plan_schedule(ctx, &client, name, text(input.interface.as_deref())?)
            }
            "policy" => clients::plan_policy(ctx, &client, name, text(input.interface.as_deref())?),
            _ => clients::plan_priority(ctx, &client, name, needed(input.priority)?),
        });
    }
    Ok(match op {
        "register" => clients::plan_register(
            ctx,
            mac(input.mac.as_deref())?,
            text(input.value.as_deref())?,
        ),
        "remove" => clients::plan_remove(ctx, client_mac()?),
        "default_policy" => clients::plan_default_policy(ctx, selection()?),
        "interface_policy" => {
            clients::plan_interface_policy(ctx, text(input.interface.as_deref())?, selection()?)
        }
        _ => clients::plan_wake(ctx, client_mac()?),
    })
}

/// Applies a client or DHCP plan through the domain executor.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: transmitted work may precede verification or recovery cleanup.
async fn apply_planned(
    server: &KccMcp,
    opened: &Opened,
    planned: (ChangeOp, bool, Area),
) -> Result<Value, McpFailure> {
    let (operation, confirm, area) = planned;
    let result = apply(
        server,
        opened,
        (&operation, confirm, async |changes| {
            if area == Area::Dhcp {
                dhcp::apply(changes, &opened.2, &operation).await
            } else {
                clients::apply(changes, &opened.2, &operation).await
            }
            .map_err(map_workflow)
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}

/// Runs one client write. `schedule` and `policy` take the schedule or policy in
/// `interface` and the client's registration name in `value`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply_planned`; dropped mid-way, the change
// may be applied without its read-back, verification or timer cleanup.
pub(super) async fn clients(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: ClientInput = parse(arguments)?;
    check_op(CLIENT_OPS, &input.op)?;
    check_remove(
        &["speed_limit", "unregistered_speed_limit"],
        &input.op,
        input.remove,
    )?;
    let opened = open(
        server,
        Area::Clients,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    if matches!(
        input.op.as_str(),
        "speed_limit" | "unregistered_speed_limit"
    ) {
        let limit = speed::Limit {
            whose: if input.op == "speed_limit" {
                speed::Whose::Client(input.mac.as_deref())
            } else {
                speed::Whose::Unregistered
            },
            rate: input.rate,
            upstream: input.upstream,
            schedule: input.schedule.as_deref(),
            remove: input.remove,
            confirm: input.confirm,
        };
        return speed::run(server, &opened, &limit).await;
    }
    let operation = plan_client(&opened.2, &input).await?.map_err(map_domain)?;
    apply_planned(server, &opened, (operation, input.confirm, Area::Clients)).await
}

/// Runs one DHCP write.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply_planned`; dropped mid-way, the change
// may be applied without its read-back, verification or timer cleanup.
pub(super) async fn dhcp(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: DhcpInput = parse(arguments)?;
    check_op(DHCP_OPS, &input.op)?;
    let opened = open(
        server,
        Area::Dhcp,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    let ctx = &opened.2;
    let operation = if input.remove {
        if input.op == "pool" {
            dhcp::plan_remove_pool(ctx, text(input.name.as_deref())?).await
        } else {
            dhcp::plan_remove_static_lease(ctx, mac(input.mac.as_deref())?).await
        }
    } else if input.op == "pool" {
        let mut pool = PoolConfig::new(
            text(input.name.as_deref())?.to_owned(),
            ipv4(input.begin.as_deref())?,
            ipv4(input.end.as_deref())?,
        );
        pool.interface = input.interface.clone().unwrap_or_default();
        pool.enabled = input.enabled.unwrap_or(true);
        dhcp::plan_pool(ctx, &pool)
    } else {
        dhcp::plan_static_lease(
            ctx,
            mac(input.mac.as_deref())?,
            ipv4(input.begin.as_deref())?,
        )
        .await
    }
    .map_err(map_domain)?;
    apply_planned(server, &opened, (operation, input.confirm, Area::Dhcp)).await
}
