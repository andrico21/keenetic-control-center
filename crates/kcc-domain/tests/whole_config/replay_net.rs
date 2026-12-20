//! (B) Routing, NAT and policies, replayed on the items of the configuration and on one
//! synthetic item of each kind.

use kcc_app::workflow::ChangeSet;
use kcc_domain::{
    ChangeOp, DomainError, DomainId, RouterCtx,
    nat::{
        self,
        model::{ForwardTarget, PortForward, Protocol},
    },
    policies::{
        self,
        dns_route::model::PolicyDnsRoute,
        model::{PolicyPermit, PolicyRateLimit, PolicyRoute, RateDirection},
    },
    routing::{
        self,
        model::{Ipv4Route, Ipv6Route},
        tracking::{self, model::VrrpTrack},
    },
};
use serde_json::Value;

use crate::{
    capture::TestResult,
    outcome,
    replay_ops::{Outcomes, Replayed, go, keys, rows, text},
    support::Fixture,
};

/// Applies the planned operation with `apply` in a change set of its own.
pub(crate) async fn applied<T, E>(
    fixture: &Fixture,
    planned: kcc_domain::Result<ChangeOp>,
    apply: impl AsyncFnOnce(&mut ChangeSet, &RouterCtx, &ChangeOp) -> Result<T, E>,
) -> TestResult<outcome::Outcome>
where
    DomainError: From<E>,
{
    let op = match planned {
        Ok(op) => op,
        Err(error) => return Ok(outcome::of::<()>(&Err(error))),
    };
    let mut changes = fixture.changes().await?;
    let result = apply(&mut changes, fixture.context(), &op)
        .await
        .map(drop)
        .map_err(DomainError::from);
    drop(changes);
    Ok(outcome::of(&result))
}

/// Every configured IPv4 and IPv6 route removed, and one synthetic route of each added.
async fn routing_ops(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = (DomainId::Routing, "ipv4_route");
    for row in rows(rc, "/ip/route") {
        let (Some(network), Some(mask), Some(gateway)) = (
            text(row, "network"),
            text(row, "mask"),
            text(row, "gateway"),
        ) else {
            continue;
        };
        let mut route = Ipv4Route::network(&network, &mask, &gateway);
        if let Some(interface) = text(row, "interface") {
            route = route.on_interface(&interface);
        }
        go(
            fixture,
            out,
            domain,
            routing::change::plan_remove_ipv4(router, &route)
                .and_then(|op| routing::change::request(&op)),
        )
        .await?;
    }
    let added = Ipv4Route::network("198.51.100.0", "255.255.255.0", "192.0.2.1");
    go(
        fixture,
        out,
        domain,
        routing::change::plan_add_ipv4(router, &added).and_then(|op| routing::change::request(&op)),
    )
    .await?;
    let added6 = Ipv6Route::via_gateway("2001:db8::/32", "2001:db8:1::1");
    let domain6 = (DomainId::Routing, "ipv6_route");
    go(
        fixture,
        out,
        domain6,
        routing::change::plan_add_ipv6(router, &added6)
            .and_then(|op| routing::change::request(&op)),
    )
    .await?;
    let removed6 = routing::change::plan_remove_ipv6(router, &added6)
        .and_then(|op| routing::change::request(&op));
    go(fixture, out, domain6, removed6).await
}

/// The port forward a configured `ip static` row names.
///
/// The row may be in whatever form the router keeps it: from an interface or from an address
/// and mask, with or without a protocol and ports, to an address, a registered host or an
/// interface.
fn configured_forward(row: &Value) -> Option<PortForward> {
    let mut rule = PortForward::to_address(Protocol::Tcp, "", 0, "");
    rule.protocol = match text(row, "protocol").as_deref() {
        Some("tcp") => Some(Protocol::Tcp),
        Some("udp") => Some(Protocol::Udp),
        Some("tcpudp") => Some(Protocol::TcpUdp),
        Some("icmp") => Some(Protocol::Icmp),
        Some("gre") => Some(Protocol::Gre),
        Some("ipip") => Some(Protocol::IpIp),
        Some(_) | None => None,
    };
    match (
        text(row, "interface"),
        text(row, "address"),
        text(row, "mask"),
    ) {
        (Some(interface), _, _) => rule.interface = interface,
        (None, Some(address), Some(mask)) => rule.network = Some((address, mask)),
        (None, _, _) => return None,
    }
    rule.port = text(row, "port").and_then(|number| number.parse().ok());
    rule.end_port = text(row, "end-port").and_then(|number| number.parse().ok());
    rule.to_port = text(row, "to-port").and_then(|number| number.parse().ok());
    rule.target = match (
        text(row, "to-address"),
        text(row, "to-host"),
        text(row, "to-interface"),
    ) {
        (Some(address), _, _) => ForwardTarget::Address(address),
        (None, Some(mac), _) => ForwardTarget::Host(mac),
        (None, None, Some(interface)) => ForwardTarget::Interface(interface),
        (None, None, None) => return None,
    };
    Some(rule)
}

/// Every configured port forward, in every form, and translated interface removed, one of each
/// added.
async fn nat_ops(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let forward = PortForward::to_address(Protocol::Tcp, "Bridge0", 8_080, "192.0.2.11");
    for planned in [
        nat::change::plan_add_forward(router, &forward),
        nat::change::plan_remove_forward(router, &forward),
    ] {
        let outcome = applied(fixture, planned, async |changes, ctx, op| {
            nat::change::apply(changes, ctx, op).await
        })
        .await?;
        out.push(Replayed::new(DomainId::Nat, "forward", outcome));
    }
    for row in rows(rc, "/ip/static") {
        let Some(configured) = configured_forward(row) else {
            continue;
        };
        let outcome = applied(
            fixture,
            nat::change::plan_remove_forward(router, &configured),
            async |changes, ctx, op| nat::change::apply(changes, ctx, op).await,
        )
        .await?;
        out.push(Replayed::new(DomainId::Nat, "forward", outcome));
    }
    let mut interfaces: Vec<String> = rows(rc, "/ip/nat")
        .iter()
        .filter_map(|row| text(row, "interface"))
        .collect();
    interfaces.push("Bridge0".to_owned());
    for name in interfaces {
        for planned in [
            nat::change::plan_add_interface(router, &name),
            nat::change::plan_remove_interface(router, &name),
        ] {
            let outcome = applied(fixture, planned, async |changes, ctx, op| {
                nat::change::apply(changes, ctx, op).await
            })
            .await?;
            out.push(Replayed::new(DomainId::Nat, "interface", outcome));
        }
    }
    Ok(())
}

/// The tracking operations on a synthetic object, group and interface: the 5.2 commands the
/// replayed router's catalog lacks, so the planner refuses each before any request.
async fn tracking_ops(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let attachment = VrrpTrack::new("Bridge0", 1, "track-31", 10);
    let plans = [
        (
            "track_ip_routing",
            tracking::plan::add_ip_routing(router, "track-31", "Bridge0").await,
        ),
        (
            "track_ip_routing",
            tracking::plan::remove(router, "track-31").await,
        ),
        (
            "track_list_boolean",
            tracking::plan::add_list_boolean(router, "track-32", "and").await,
        ),
        (
            "vrrp_track",
            tracking::plan::attach(router, &attachment).await,
        ),
        (
            "vrrp_track",
            tracking::plan::detach(router, "Bridge0", 1, "track-31").await,
        ),
    ];
    for (op, planned) in plans {
        let outcome = applied(fixture, planned, async |changes, ctx, planned_op| {
            tracking::apply::apply(changes, ctx, planned_op).await
        })
        .await?;
        out.push(Replayed::new(DomainId::Routing, op, outcome));
    }
    Ok(())
}

/// Every operation on every policy of `rc`, and a synthetic policy.
async fn policies_ops(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let mut names = keys(rc, "/ip/policy");
    names.push("Policy31".to_owned());
    for name in names {
        let permit = PolicyPermit::new("Bridge0");
        let route = PolicyRoute::network("198.51.100.0", "255.255.255.0", "Bridge0");
        let limit = PolicyRateLimit::automatic("Bridge0", RateDirection::Input);
        let dns_route = PolicyDnsRoute::through_interface("list-31", "Bridge0");
        let plans = [
            ("policy", policies::change::plan::create(router, &name)),
            (
                "description",
                policies::change::plan::description(router, &name, Some("text-31")),
            ),
            (
                "permit",
                policies::change::plan::permit(router, &name, &permit, true),
            ),
            (
                "permit",
                policies::change::plan::permit(router, &name, &permit, false),
            ),
            (
                "multipath",
                policies::change::plan::multipath(router, &name, true),
            ),
            (
                "route",
                policies::change::plan::route(router, &name, &route, true),
            ),
            (
                "rate_limit_input",
                policies::change::plan::rate_limit(router, &name, &limit, true),
            ),
            (
                "rate_limit_output",
                policies::change::plan::rate_limit(
                    router,
                    &name,
                    &PolicyRateLimit::automatic("Bridge0", RateDirection::Output),
                    true,
                ),
            ),
            (
                "standalone",
                policies::change::plan::standalone(router, &name, true),
            ),
            ("policy", policies::change::plan::remove(router, &name)),
            (
                "dns_route",
                policies::dns_route::plan::plan(router, &name, &dns_route, true).await,
            ),
            (
                "dns_route",
                policies::dns_route::plan::plan(router, &name, &dns_route, false).await,
            ),
        ];
        for (op, planned) in plans {
            let outcome = applied(fixture, planned, async |changes, ctx, planned_op| {
                if op == "dns_route" {
                    policies::dns_route::apply::apply(changes, ctx, planned_op).await
                } else {
                    policies::change::apply::apply(changes, ctx, planned_op).await
                }
            })
            .await?;
            out.push(Replayed::new(DomainId::Policies, op, outcome));
        }
    }
    Ok(())
}

/// Every operation of this module.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    routing_ops(fixture, rc, out).await?;
    tracking_ops(fixture, out).await?;
    nat_ops(fixture, rc, out).await?;
    policies_ops(fixture, rc, out).await
}
