//! `kcc_nat_write` and `kcc_firewall_write`.

use kcc_domain::{
    DomainError, RouterCtx,
    firewall::{
        change as firewall_change,
        model::{Action, Direction, Protocol as RuleProtocol, Rule},
    },
    nat::{
        change as nat_change,
        model::{ForwardTarget, PortForward, Protocol},
    },
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use super::common::{applied, apply, check_op, needed, open, text};
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{errors::map_domain, route::parse},
};

/// NAT write operations.
pub(super) const NAT_OPS: &[&str] = &["forward", "interface"];

/// Firewall write operations.
pub(super) const FIREWALL_OPS: &[&str] = &["rule", "binding"];

/// A transport protocol.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(super) enum Transport {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// TCP and UDP (port forwards only).
    TcpUdp,
    /// ICMP.
    Icmp,
    /// Any IP protocol (access lists only).
    Ip,
    /// GRE (removing a port forward only).
    Gre,
    /// IP-in-IP (removing a port forward only).
    Ipip,
}

/// An access-list rule verdict.
#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(super) enum Verdict {
    /// Accept matching traffic.
    #[default]
    Permit,
    /// Reject matching traffic.
    Deny,
}

/// Arguments of `kcc_nat_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct NatInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a management change.
    #[serde(default)]
    confirm: bool,
    /// Ingress interface; a forward removed by its incoming network names `network` and
    /// `mask` instead.
    #[serde(default)]
    interface: Option<String>,
    /// Removes the forward or NAT interface instead of adding it. A forward is removed by
    /// the whole row the router lists: the protocol and ports it has, and the one target it
    /// forwards to.
    #[serde(default)]
    remove: bool,
    /// Forward protocol; optional when a forward is removed.
    #[serde(default)]
    protocol: Option<Transport>,
    /// External port; optional when a forward is removed.
    #[serde(default)]
    port: Option<u16>,
    /// Last external port of a range (removal only).
    #[serde(default)]
    end_port: Option<u16>,
    /// Internal IPv4 address.
    #[serde(default)]
    address: Option<String>,
    /// Target registered host MAC address (removal only).
    #[serde(default)]
    to_host: Option<String>,
    /// Target interface (removal only).
    #[serde(default)]
    to_interface: Option<String>,
    /// Incoming network address, with `mask`, of a forward removed by it (removal only).
    #[serde(default)]
    network: Option<String>,
    /// Mask of `network` (removal only).
    #[serde(default)]
    mask: Option<String>,
    /// Translated internal port.
    #[serde(default)]
    to_port: Option<u16>,
}

/// The checked text of the optional argument `value`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn named(value: Option<&String>) -> Result<Option<&str>, McpFailure> {
    value.map(|found| text(Some(found.as_str()))).transpose()
}

/// The forward a `kcc_nat_write` forward operation names.
///
/// An addition names an interface, a protocol, a port and an address. A removal may name any
/// row the router lists: no protocol or port, a range, a network instead of an interface,
/// and a host or an interface as the target.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn forward(input: &NatInput) -> Result<PortForward, McpFailure> {
    let mut rule = PortForward::to_address(Protocol::Tcp, "", 0, "");
    rule.protocol = input
        .protocol
        .map(|transport| match transport {
            Transport::Tcp => Ok(Protocol::Tcp),
            Transport::Udp => Ok(Protocol::Udp),
            Transport::TcpUdp => Ok(Protocol::TcpUdp),
            Transport::Icmp => Ok(Protocol::Icmp),
            Transport::Gre => Ok(Protocol::Gre),
            Transport::Ipip => Ok(Protocol::IpIp),
            Transport::Ip => Err(McpFailure::InvalidArguments),
        })
        .transpose()?;
    match (
        named(input.interface.as_ref())?,
        named(input.network.as_ref())?,
        named(input.mask.as_ref())?,
    ) {
        (Some(interface), None, None) => interface.clone_into(&mut rule.interface),
        (None, Some(address), Some(mask)) => {
            rule.network = Some((address.to_owned(), mask.to_owned()));
        }
        _ => return Err(McpFailure::InvalidArguments),
    }
    rule.port = input.port;
    rule.end_port = input.end_port;
    rule.to_port = input.to_port;
    rule.target = match (
        named(input.address.as_ref())?,
        named(input.to_host.as_ref())?,
        named(input.to_interface.as_ref())?,
    ) {
        (Some(address), None, None) => ForwardTarget::Address(address.to_owned()),
        (None, Some(host), None) => ForwardTarget::Host(host.to_owned()),
        (None, None, Some(interface)) => ForwardTarget::Interface(interface.to_owned()),
        _ => return Err(McpFailure::InvalidArguments),
    };
    let addition_forms = input.end_port.is_some()
        || input.network.is_some()
        || input.to_host.is_some()
        || input.to_interface.is_some();
    if !input.remove && (addition_forms || input.protocol.is_none() || input.port.is_none()) {
        return Err(McpFailure::InvalidArguments);
    }
    Ok(rule)
}

/// Arguments of `kcc_firewall_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct FirewallInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a management change.
    #[serde(default)]
    confirm: bool,
    /// Access-list name.
    acl: String,
    /// Removes the rule or binding instead of adding it.
    #[serde(default)]
    remove: bool,
    /// Rule verdict, `permit` by default.
    #[serde(default)]
    verdict: Verdict,
    /// Rule protocol.
    #[serde(default)]
    protocol: Option<Transport>,
    /// Source address.
    #[serde(default)]
    source: Option<String>,
    /// Destination address.
    #[serde(default)]
    destination: Option<String>,
    /// Destination port (`tcp` and `udp` rules only).
    #[serde(default)]
    port: Option<u16>,
    /// Interface for `binding`.
    #[serde(default)]
    interface: Option<String>,
    /// Binds outbound traffic instead of inbound.
    #[serde(default)]
    outbound: bool,
}

/// Runs one NAT write.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: transmitted work may precede verification or recovery cleanup.
pub(super) async fn nat(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: NatInput = parse(arguments)?;
    check_op(NAT_OPS, &input.op)?;
    let opened = open(
        server,
        Area::Nat,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    let ctx = &opened.2;
    let operation = if input.op == "interface" {
        let interface = text(input.interface.as_deref())?;
        if input.remove {
            nat_change::plan_remove_interface(ctx, interface)
        } else {
            nat_change::plan_add_interface(ctx, interface)
        }
    } else {
        let rule = forward(&input)?;
        if input.remove {
            nat_change::plan_remove_forward(ctx, &rule)
        } else {
            nat_change::plan_add_forward(ctx, &rule)
        }
    }
    .map_err(map_domain)?;
    let result = apply(
        server,
        &opened,
        (&operation, input.confirm, async |changes| {
            nat_change::apply(changes, ctx, &operation)
                .await
                .map_err(map_domain)
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}

/// Plans one firewall change.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn plan_firewall(
    ctx: &RouterCtx,
    input: &FirewallInput,
) -> Result<Result<firewall_change::Plan, DomainError>, McpFailure> {
    let acl = text(Some(&input.acl))?;
    if input.op == "binding" {
        let direction = if input.outbound {
            Direction::Out
        } else {
            Direction::In
        };
        return Ok(firewall_change::plan_bind(
            ctx,
            text(input.interface.as_deref())?,
            acl,
            direction,
            !input.remove,
        ));
    }
    let protocol = match needed(input.protocol)? {
        Transport::Tcp => RuleProtocol::Tcp,
        Transport::Udp => RuleProtocol::Udp,
        Transport::Icmp => RuleProtocol::Icmp,
        Transport::Ip => RuleProtocol::Ip,
        Transport::TcpUdp | Transport::Gre | Transport::Ipip => {
            return Err(McpFailure::InvalidArguments);
        }
    };
    let action = match input.verdict {
        Verdict::Permit => Action::Permit,
        Verdict::Deny => Action::Deny,
    };
    let mut rule = Rule::new(
        action,
        protocol,
        text(input.source.as_deref())?,
        text(input.destination.as_deref())?,
    );
    rule.destination_port = input.port;
    Ok(if input.remove {
        firewall_change::plan_remove_rule(ctx, acl, &rule)
    } else {
        firewall_change::plan_add_rule(ctx, acl, &rule)
    })
}

/// Runs one firewall write.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: transmitted work may precede verification or recovery cleanup.
pub(super) async fn firewall(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: FirewallInput = parse(arguments)?;
    check_op(FIREWALL_OPS, &input.op)?;
    let opened = open(
        server,
        Area::Firewall,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    let operation = plan_firewall(&opened.2, &input)?
        .map_err(map_domain)?
        .classify(&opened.2)
        .await;
    let result = apply(
        server,
        &opened,
        (operation.operation(), input.confirm, async |changes| {
            firewall_change::apply(changes, &opened.2, &operation)
                .await
                .map_err(map_domain)
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}
