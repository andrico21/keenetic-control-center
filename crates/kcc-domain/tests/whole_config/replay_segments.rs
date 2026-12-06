//! (B) The speed limits and the segment options, replayed on the items of the configuration
//! and on one synthetic item of each kind.

use kcc_domain::{
    ChangeOp, DomainId,
    interfaces::{ManagementVerdict, detect_management},
    segments::options::{
        self,
        model::{IgmpRole, IgmpVersion, Ipv6Mode, Ipv6Subnet, SegmentOption},
    },
    traffic_shape::{
        self,
        model::{SegmentLimit, Shape, SpeedLimit},
    },
};
use kcc_rci::ObjectName;
use serde_json::Value;

use crate::{
    capture::TestResult,
    replay_net::applied,
    replay_ops::{Outcomes, Replayed, keys, rows, text},
    support::Fixture,
};

/// A limit of `kilobits` kilobits per second.
fn limit(kilobits: u32) -> TestResult<Shape> {
    Ok(Shape::new(SpeedLimit::new(kilobits)?))
}

/// Applies the planned speed-limit change `planned` and records its outcome under `op`.
async fn replay_limit(
    fixture: &Fixture,
    (domain, op): (DomainId, &'static str),
    planned: kcc_domain::Result<ChangeOp>,
    out: &mut Outcomes,
) -> TestResult {
    let outcome = applied(fixture, planned, async |changes, _ctx, plan| {
        traffic_shape::apply(changes, plan).await
    })
    .await?;
    out.push(Replayed::new(domain, op, outcome));
    Ok(())
}

/// The per-client, unregistered-client and segment limits: each client row of the
/// configuration and a synthetic one set and removed, and the same for the segments.
async fn shapes(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let client = (DomainId::Clients, "speed_limit");
    let unregistered = (DomainId::Clients, "unregistered_speed_limit");
    let segment = (DomainId::Segments, "speed_limit");
    let mut macs: Vec<String> = rows(rc, "/ip/traffic-shape/host")
        .iter()
        .filter_map(|row| text(row, "mac"))
        .collect();
    macs.push("02:00:00:00:31:31".to_owned());
    for mac in macs {
        replay_limit(
            fixture,
            client,
            traffic_shape::plan_client(router, mac.parse()?, &limit(5_000)?),
            out,
        )
        .await?;
        replay_limit(
            fixture,
            client,
            traffic_shape::plan_remove_client(router, mac.parse()?).await,
            out,
        )
        .await?;
    }
    replay_limit(
        fixture,
        unregistered,
        traffic_shape::plan_unregistered(router, &limit(2_000)?),
        out,
    )
    .await?;
    replay_limit(
        fixture,
        unregistered,
        traffic_shape::plan_remove_unregistered(router).await,
        out,
    )
    .await?;
    let mut bridges = keys(rc, "/interface")
        .into_iter()
        .filter(|name| name.starts_with("Bridge"))
        .collect::<Vec<_>>();
    bridges.dedup();
    for name in bridges {
        let interface: ObjectName = name.parse()?;
        let verdict = interfaces_verdict(fixture, &interface).await;
        replay_limit(
            fixture,
            segment,
            traffic_shape::plan_segment(
                router,
                &SegmentLimit::new(interface.clone(), limit(4_000)?),
                verdict,
            )
            .await,
            out,
        )
        .await?;
        replay_limit(
            fixture,
            segment,
            traffic_shape::plan_remove_segment(router, &interface, verdict).await,
            out,
        )
        .await?;
    }
    Ok(())
}

/// The management verdict of `interface`, as the front ends read it before planning a segment
/// limit; the fail-closed one when the router cannot say.
async fn interfaces_verdict(fixture: &Fixture, interface: &ObjectName) -> ManagementVerdict {
    detect_management(fixture.context(), interface)
        .await
        .unwrap_or(ManagementVerdict::Unknown)
}

/// The options of the configuration: each IGMP role and IPv6 subnet it has, and one synthetic
/// option of every kind, each applied and, where it can be removed, removed.
async fn segment_options(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let name = |text: &str| text.parse::<ObjectName>();
    let mut planned = vec![
        SegmentOption::MdnsRelay { enabled: false },
        SegmentOption::MdnsRelay { enabled: true },
        SegmentOption::MdnsEnforce { enabled: true },
        SegmentOption::IgmpFastLeave { enabled: true },
        SegmentOption::IgmpForce(Some(IgmpVersion::V2)),
        SegmentOption::IgmpForce(None),
        SegmentOption::PppoePass {
            wan: name("GigabitEthernet1")?,
            lan: name("Bridge0")?,
        },
        SegmentOption::RemovePppoePass,
        SegmentOption::Ipv6Subnet(Ipv6Subnet::new(name("subnet-31")?, name("Bridge0")?)),
        SegmentOption::RemoveIpv6Subnet {
            name: name("subnet-31")?,
        },
    ];
    for interface in keys(rc, "/interface") {
        for role in [IgmpRole::Upstream, IgmpRole::Downstream, IgmpRole::Fork] {
            planned.push(SegmentOption::IgmpRole {
                interface: name(&interface)?,
                role,
                enabled: false,
            });
        }
    }
    planned.push(SegmentOption::IgmpRole {
        interface: name("Bridge0")?,
        role: IgmpRole::Downstream,
        enabled: true,
    });
    for subnet in keys(rc, "/ipv6/subnet") {
        let mut again = Ipv6Subnet::new(name(&subnet)?, name("Bridge0")?);
        again.mode = Some(Ipv6Mode::Slaac);
        again.prefix_length = Some(64);
        planned.push(SegmentOption::Ipv6Subnet(again));
        planned.push(SegmentOption::RemoveIpv6Subnet {
            name: name(&subnet)?,
        });
    }
    for option in planned {
        let plan = options::plan_option(router, &option).await;
        let outcome = applied(fixture, plan, async |changes, _ctx, operation| {
            options::apply(changes, operation).await
        })
        .await?;
        out.push(Replayed::of_change(DomainId::Segments, &option, outcome));
    }
    Ok(())
}

/// Every speed-limit and segment-option operation, planned and sent through the protected
/// workflow.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    shapes(fixture, rc, out).await?;
    segment_options(fixture, rc, out).await
}
