//! `kcc_nat_write`: port forwards, address translation and IPv6 pinholes.

use kcc_domain::nat::{
    change as nat_change,
    model::{ForwardTarget, PortForward, Protocol},
    pinhole::{
        change as pinhole_change,
        model::{Pinhole, Protocol as PinholeProtocol},
    },
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use super::{
    common::{applied, apply, apply_cli, check_op, open, text},
    filtering::Transport,
};
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{errors::map_domain, route::parse},
};

/// NAT write operations.
pub(super) const NAT_OPS: &[&str] = &["forward", "interface", "ipv6_pinhole"];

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
    /// MAC address of the host an `ipv6_pinhole` leads to.
    #[serde(default)]
    mac: Option<String>,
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
            Transport::Ip
            | Transport::Ipv6
            | Transport::Esp
            | Transport::Ahp
            | Transport::Pcp
            | Transport::Sctp
            | Transport::Icmp6 => Err(McpFailure::InvalidArguments),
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

/// The IPv6 pinhole a `kcc_nat_write` `ipv6_pinhole` call names.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn pinhole(input: &NatInput) -> Result<Pinhole, McpFailure> {
    let mut found = Pinhole::new(text(input.mac.as_deref())?).map_err(map_domain)?;
    if let Some(interface) = named(input.interface.as_ref())? {
        found = found.on_interface(interface);
    }
    if let Some(transport) = input.protocol {
        found = found.with_protocol(match transport {
            Transport::Tcp => PinholeProtocol::Tcp,
            Transport::Udp => PinholeProtocol::Udp,
            Transport::TcpUdp => PinholeProtocol::TcpUdp,
            Transport::Icmp6 => PinholeProtocol::Icmp6,
            Transport::Icmp
            | Transport::Ip
            | Transport::Gre
            | Transport::Ipip
            | Transport::Ipv6
            | Transport::Esp
            | Transport::Ahp
            | Transport::Pcp
            | Transport::Sctp => return Err(McpFailure::InvalidArguments),
        });
    }
    match (input.port, input.end_port) {
        (Some(first), last) => found.with_ports(first, last).map_err(map_domain),
        (None, None) => Ok(found),
        (None, Some(_)) => Err(McpFailure::InvalidArguments),
    }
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
    if input.op == "ipv6_pinhole" {
        let found = pinhole(&input)?;
        let planning = if input.remove {
            pinhole_change::plan_remove(ctx, &found).await
        } else {
            pinhole_change::plan_add(ctx, &found).await
        };
        return apply_cli(
            server,
            &opened,
            (planning, input.confirm, pinhole_change::request),
        )
        .await;
    }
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
