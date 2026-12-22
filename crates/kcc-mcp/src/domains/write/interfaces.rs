//! `kcc_interfaces_write` and `kcc_wan_write`.

use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    interfaces::{
        self, SecurityLevel,
        port_link::{self, Duplex, Kind, Setting, Speed},
    },
    wan::{self, StaticAddress},
};
use kcc_rci::ObjectName;
use schemars::JsonSchema;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::Value;

use super::common::{
    Opened, applied, apply, apply_cli, check_op, check_remove, ipv4, needed, object, open, secret,
    text,
};
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{errors::map_domain, route::parse},
};

/// Interface write operations.
pub(super) const INTERFACE_OPS: &[&str] = &[
    "up",
    "down",
    "description",
    "security_level",
    "speed",
    "duplex",
    "flowcontrol",
    "link_group",
];

/// The interface operations that can return to the router's default.
const LINK_OPS: &[&str] = &["speed", "duplex", "flowcontrol", "link_group"];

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
];

/// An interface security zone.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(super) enum Level {
    /// Untrusted zone.
    Public,
    /// Trusted zone.
    Private,
    /// Isolated zone.
    Protected,
}

/// Arguments of `kcc_interfaces_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct InterfaceInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a change to the interface carrying the management connection.
    #[serde(default)]
    confirm: bool,
    /// Interface name.
    name: String,
    /// New description for `description`.
    #[serde(default)]
    description: Option<String>,
    /// Zone for `security_level`.
    #[serde(default)]
    level: Option<Level>,
    /// For `speed` (`auto`, `10`, `100`, `1000`) and `duplex` (`auto`, `full`, `half`).
    #[serde(default)]
    value: Option<String>,
    /// Returns the port's `speed`, `duplex`, `flowcontrol` or `link_group` setting to the
    /// router's default (switches flow control or link aggregation off).
    #[serde(default)]
    reset: bool,
}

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
    /// Priority or MTU.
    #[serde(default)]
    number: Option<i64>,
    /// Enables `default_route`.
    #[serde(default)]
    enabled: Option<bool>,
    /// `host_uniq`: clears the connection's Host-Uniq tag instead of setting the hexadecimal
    /// digits of `value`. Every other operation refuses it.
    #[serde(default)]
    remove: bool,
    /// PPP password for `password`; never returned or logged.
    #[serde(default)]
    #[schemars(with = "Option<String>")]
    secret: Option<SecretString>,
}

/// Runs one interface write, a management one inside the router's recovery timer.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply`; dropped mid-way, the change may be
// applied before its read-back or timer cleanup.
pub(super) async fn interfaces(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: InterfaceInput = parse(arguments)?;
    check_op(INTERFACE_OPS, &input.op)?;
    check_remove(LINK_OPS, &input.op, input.reset)?;
    let opened = open(
        server,
        Area::Interfaces,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    let (_identity, _router, ctx) = &opened;
    let name = object(Some(&input.name))?;
    let operation = match input.op.as_str() {
        "up" => interfaces::plan_up(ctx, &name),
        "down" => {
            let verdict = interfaces::detect_management(ctx, &name)
                .await
                .map_err(map_domain)?;
            interfaces::plan_down(ctx, &name, verdict)
        }
        "description" => {
            interfaces::plan_description(ctx, &name, text(input.description.as_deref())?)
        }
        "speed" | "duplex" | "flowcontrol" | "link_group" => link(ctx, &name, &input).await?,
        _ => {
            let verdict = interfaces::detect_management(ctx, &name)
                .await
                .map_err(map_domain)?;
            let level = match needed(input.level)? {
                Level::Public => SecurityLevel::Public,
                Level::Private => SecurityLevel::Private,
                Level::Protected => SecurityLevel::Protected,
            };
            interfaces::plan_security_level(ctx, &name, level, verdict)
        }
    }
    .map_err(map_domain)?;
    let result = apply(
        server,
        &opened,
        (&operation, input.confirm, async |changes| {
            interfaces::apply(changes, &name, &operation)
                .await
                .map_err(|error| map_domain(DomainError::from(error)))
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}

/// Plans a port link setting: its value, its switch on, or its return to the router's default.
///
/// # Errors
///
/// Returns an `McpFailure` for a missing or unknown value.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests; cancellation changes nothing on the router.
async fn link(
    ctx: &RouterCtx,
    name: &ObjectName,
    input: &InterfaceInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let (kind, setting) = match input.op.as_str() {
        "speed" => (
            Kind::Speed,
            (!input.reset).then(|| {
                Speed::from_word(input.value.as_deref().unwrap_or_default()).map(Setting::Speed)
            }),
        ),
        "duplex" => (
            Kind::Duplex,
            (!input.reset).then(|| {
                Duplex::from_word(input.value.as_deref().unwrap_or_default()).map(Setting::Duplex)
            }),
        ),
        "flowcontrol" => (
            Kind::FlowControl,
            (!input.reset).then_some(Some(Setting::FlowControl)),
        ),
        _ => (
            Kind::Aggregation,
            (!input.reset).then_some(Some(Setting::Aggregation)),
        ),
    };
    Ok(match setting {
        None => port_link::plan_reset(ctx, name, kind).await,
        Some(Some(chosen)) => port_link::plan(ctx, name, chosen).await,
        Some(None) => return Err(McpFailure::InvalidArguments),
    })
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
    check_remove(&["host_uniq"], &input.op, input.remove)?;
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
