//! `kcc_wan_write`.

use kcc_domain::{
    ChangeOp, DomainError, RouterCtx, interfaces,
    wan::{self, StaticAddress},
};
use kcc_rci::ObjectName;
use schemars::JsonSchema;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::Value;

use super::common::{
    Opened, apply_cli, check_op, check_remove, ipv4, needed, object, open, secret, text,
};
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{errors::map_domain, route::parse},
};

/// WAN write operations.
pub(super) const WAN_OPS: &[&str] = &[
    "create",
    "delete",
    "address_static",
    "address_dhcp",
    "identity",
    "password",
    "connect_via",
    "priority",
    "mtu",
    "default_route",
    "host_uniq",
    "on_demand",
    "on_demand_timeout",
];

/// Arguments of `kcc_wan_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct WanInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a change to the management connection.
    #[serde(default)]
    confirm: bool,
    /// Connection interface name.
    name: String,
    /// Identity, IPv4 address, or upstream interface name.
    #[serde(default)]
    value: Option<String>,
    /// IPv4 mask for `address_static`.
    #[serde(default)]
    mask: Option<String>,
    /// Priority, MTU, or the seconds of `on_demand_timeout`.
    #[serde(default)]
    number: Option<i64>,
    /// Enables `default_route` or `on_demand`.
    #[serde(default)]
    enabled: Option<bool>,
    /// `host_uniq`: clears the connection's Host-Uniq tag instead of setting the hexadecimal
    /// digits of `value`. `on_demand_timeout`: returns the connect time to the router's default
    /// instead of setting `number`. Every other operation refuses it.
    #[serde(default)]
    remove: bool,
    /// PPP password for `password`; never returned or logged.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    secret: Option<SecretString>,
}

/// Plans one WAN change.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only plans from read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn plan_wan(
    ctx: &RouterCtx,
    name: &ObjectName,
    input: WanInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    Ok(match input.op.as_str() {
        "create" => wan::plan_create(ctx, name).await,
        "delete" => wan::plan_delete(ctx, name).await,
        "address_static" => {
            let address =
                StaticAddress::new(ipv4(input.value.as_deref())?, ipv4(input.mask.as_deref())?);
            let verdict = interfaces::detect_management(ctx, name)
                .await
                .map_err(map_domain)?;
            wan::plan_static_address(ctx, address, verdict)
        }
        "address_dhcp" => {
            let verdict = interfaces::detect_management(ctx, name)
                .await
                .map_err(map_domain)?;
            wan::plan_dhcp(ctx, verdict)
        }
        "identity" => wan::plan_identity(ctx, name, text(input.value.as_deref())?).await,
        "password" => wan::plan_password(ctx, name, secret(input.secret)?).await,
        "connect_via" => wan::plan_connect_via(ctx, name, &object(input.value.as_deref())?).await,
        "priority" => wan::plan_priority(ctx, name, needed(input.number)?).await,
        "mtu" => wan::plan_mtu(ctx, name, needed(input.number)?).await,
        "host_uniq" => {
            let tag = if input.remove {
                None
            } else {
                Some(text(input.value.as_deref())?)
            };
            wan::host_uniq::plan(ctx, name.as_str(), tag).await
        }
        "on_demand" => {
            wan::on_demand::plan_enabled(ctx, name.as_str(), needed(input.enabled)?).await
        }
        "on_demand_timeout" => {
            let seconds = if input.remove {
                None
            } else {
                Some(needed(input.number)?)
            };
            wan::on_demand::plan_timeout(ctx, name.as_str(), seconds).await
        }
        _ => wan::plan_default_route(ctx, name, needed(input.enabled)?).await,
    })
}

/// Runs one WAN write.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply_cli`; dropped mid-way, the change may
// be applied before its read-back or timer cleanup.
pub(super) async fn wan(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: WanInput = parse(arguments)?;
    check_op(WAN_OPS, &input.op)?;
    check_remove(&["host_uniq", "on_demand_timeout"], &input.op, input.remove)?;
    let opened: Opened = open(
        server,
        Area::Wan,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    let name = object(Some(&input.name))?;
    let confirm = input.confirm;
    let planned = plan_wan(&opened.2, &name, input).await?;
    apply_cli(
        server,
        &opened,
        (planned, confirm, |operation: &ChangeOp| {
            wan::change_request(&name, operation)
        }),
    )
    .await
}
