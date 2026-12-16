//! The capture and cable-test operations on the interfaces of the configuration: a rule is
//! set on a bridge, started, and reset again, and a port's cable is tested.

use kcc_domain::{
    DomainId,
    interfaces::read_interfaces,
    monitor::{
        self, plan,
        spec::{RawRule, RuleSpec},
    },
};
use kcc_rci::ObjectName;

use crate::{
    capture::TestResult,
    replay_ops::{Outcomes, go},
    support::Fixture,
};

/// The name of the first interface of `kind` the router lists, in the spelling of its row.
async fn first(fixture: &Fixture, kind: &str) -> TestResult<Option<ObjectName>> {
    let listed = read_interfaces(fixture.context()).await?;
    Ok(listed
        .iter()
        .filter(|(_, row)| row.kind.as_deref() == Some(kind))
        .map(|(key, row)| row.id.clone().unwrap_or_else(|| key.clone()))
        .next()
        .and_then(|name| name.parse().ok()))
}

/// Sets a bounded rule on the first bridge, starts it and resets it, then tests the first
/// port's cable, each through its planner and the change workflow.
pub(crate) async fn replay(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    let domain = DomainId::Monitor;
    if let Some(name) = first(fixture, "Bridge").await? {
        let spec = RuleSpec::parse(&RawRule {
            timeout_ms: Some("60000"),
            frame_bytes: Some("1500"),
            ..RawRule::default()
        })?;
        let planned = plan::plan_set(router, &name, &spec).await;
        go(
            fixture,
            out,
            (domain, "rule"),
            planned.map(|operation| monitor::change_request(&operation, name.as_str())),
        )
        .await?;
        let started = plan::plan_start(router, &name).await;
        go(
            fixture,
            out,
            (domain, "start"),
            started.map(|operation| monitor::change_request(&operation, name.as_str())),
        )
        .await?;
        let reset = plan::plan_reset(router, &name).await;
        go(
            fixture,
            out,
            (domain, "reset"),
            reset.map(|operation| monitor::change_request(&operation, name.as_str())),
        )
        .await?;
    }
    if let Some(port) = first(fixture, "Port").await? {
        let tested = plan::plan_cable_test(router, &port).await;
        go(
            fixture,
            out,
            (domain, "cable_test"),
            tested.map(|operation| monitor::change_request(&operation, port.as_str())),
        )
        .await?;
    }
    Ok(())
}
