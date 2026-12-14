//! `kcc_firewall_write`, and the transport protocols the firewall and NAT tools share.

use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    firewall::{
        change as firewall_change,
        ipv6::{
            change as ipv6_change,
            model::{Endpoint, Ports, Protocol as Ipv6Protocol, Rule as Ipv6Rule},
        },
        model::{Action, Direction, Protocol as RuleProtocol, Rule},
    },
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use super::common::{applied, apply, apply_cli, check_op, needed, open, text};
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{errors::map_domain, route::parse},
};

/// Firewall write operations.
pub(super) const FIREWALL_OPS: &[&str] = &["rule", "binding", "ipv6_rule", "ipv6_binding"];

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
    /// Any IPv6 packet (IPv6 access lists only).
    Ipv6,
    /// Encapsulating Security Payload (IPv6 access lists only).
    Esp,
    /// Authentication Header (IPv6 access lists only).
    Ahp,
    /// Payload Compression Protocol (IPv6 access lists only).
    Pcp,
    /// SCTP (IPv6 access lists only).
    Sctp,
    /// `ICMPv6` (IPv6 pinholes only).
    Icmp6,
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
    /// Source address. `ipv6_rule`: `any`, an IPv6 address or an `address/length` prefix.
    #[serde(default)]
    source: Option<String>,
    /// Destination address. `ipv6_rule`: `any`, an IPv6 address or an `address/length` prefix.
    #[serde(default)]
    destination: Option<String>,
    /// Destination port (`tcp` and `udp` rules only).
    #[serde(default)]
    port: Option<u16>,
    /// Source port of an `ipv6_rule` (`tcp` and `udp` only).
    #[serde(default)]
    source_port: Option<u16>,
    /// Last destination port of an `ipv6_rule` range that starts at `port`.
    #[serde(default)]
    end_port: Option<u16>,
    /// Interface for `binding`.
    #[serde(default)]
    interface: Option<String>,
    /// Binds outbound traffic instead of inbound.
    #[serde(default)]
    outbound: bool,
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
        Transport::TcpUdp
        | Transport::Gre
        | Transport::Ipip
        | Transport::Ipv6
        | Transport::Esp
        | Transport::Ahp
        | Transport::Pcp
        | Transport::Sctp
        | Transport::Icmp6 => {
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

/// The ports of one rule side: none, one, or a range from `first` to `last`.
///
/// # Errors
///
/// Returns an `McpFailure` for a range end without a start or a port the domain refuses.
fn ports(field: &str, first: Option<u16>, last: Option<u16>) -> Result<Ports, McpFailure> {
    match (first, last) {
        (None, None) => Ok(Ports::Any),
        (Some(start), end) => Ports::new(field, start, end).map_err(map_domain),
        (None, Some(_)) => Err(McpFailure::InvalidArguments),
    }
}

/// The IPv6 rule a `kcc_firewall_write` `ipv6_rule` call names.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn ipv6_rule(input: &FirewallInput) -> Result<Ipv6Rule, McpFailure> {
    let protocol = match needed(input.protocol)? {
        Transport::Tcp => Ipv6Protocol::Tcp,
        Transport::Udp => Ipv6Protocol::Udp,
        Transport::Icmp => Ipv6Protocol::Icmp,
        Transport::Ipv6 => Ipv6Protocol::Ipv6,
        Transport::Esp => Ipv6Protocol::Esp,
        Transport::Ahp => Ipv6Protocol::Ahp,
        Transport::Pcp => Ipv6Protocol::Pcp,
        Transport::Sctp => Ipv6Protocol::Sctp,
        Transport::TcpUdp | Transport::Ip | Transport::Gre | Transport::Ipip | Transport::Icmp6 => {
            return Err(McpFailure::InvalidArguments);
        }
    };
    let action = match input.verdict {
        Verdict::Permit => Action::Permit,
        Verdict::Deny => Action::Deny,
    };
    let source = Endpoint::parse("source", text(input.source.as_deref())?).map_err(map_domain)?;
    let destination =
        Endpoint::parse("destination", text(input.destination.as_deref())?).map_err(map_domain)?;
    Ipv6Rule::new(
        (action, protocol),
        (source, ports("source-port", input.source_port, None)?),
        (
            destination,
            ports("destination-port", input.port, input.end_port)?,
        ),
    )
    .map_err(map_domain)
}

/// Plans one IPv6 firewall change.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn plan_ipv6(
    ctx: &RouterCtx,
    input: &FirewallInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let acl = text(Some(&input.acl))?;
    if input.op == "ipv6_binding" {
        let direction = if input.outbound {
            Direction::Out
        } else {
            Direction::In
        };
        let interface = text(input.interface.as_deref())?;
        return Ok(if input.remove {
            ipv6_change::plan_unbind(ctx, interface, acl, direction).await
        } else {
            ipv6_change::plan_bind(ctx, interface, acl, direction).await
        });
    }
    let rule = ipv6_rule(input)?;
    Ok(if input.remove {
        ipv6_change::plan_remove_rule(ctx, acl, &rule).await
    } else {
        ipv6_change::plan_add_rule(ctx, acl, &rule).await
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
    if input.op.starts_with("ipv6_") {
        let planning = plan_ipv6(&opened.2, &input).await?;
        return apply_cli(
            server,
            &opened,
            (planning, input.confirm, ipv6_change::request),
        )
        .await;
    }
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
