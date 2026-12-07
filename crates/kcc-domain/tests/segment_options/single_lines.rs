//! The adds of this unit that are one line: a refused line leaves nothing behind.
//!
//! Only an IPv6 subnet is more than one line. A client limit (with its upload rate and its
//! schedule), the limit of every unregistered client, a segment's limit, the PPPoE pass-through,
//! an IGMP role, a multicast DNS switch and a content-filter assignment are each one line, so a
//! refusal leaves the router as it was, and the apply says so with the workflow's own error.

use kcc_domain::{
    dns::{self, DnsChange},
    segments::options::{
        self,
        error::OptionError,
        model::{IgmpRole, SegmentOption},
    },
    traffic_shape::{
        self,
        model::{SegmentLimit, Shape, SpeedLimit},
    },
};
use kcc_testkit::FaultInjection;

use crate::{
    name,
    support::{Fixture, PROFILES, TestResult},
};

/// A limit of `kilobits` for both directions.
fn limit(kilobits: u32) -> TestResult<Shape> {
    Ok(Shape::new(SpeedLimit::new(kilobits)?))
}

/// A fixture whose router refuses the next line that contains `word`.
async fn refusing(word: &str) -> TestResult<Fixture> {
    let faults = FaultInjection::default().fail_parse_matching(word, 1);
    Fixture::spawn_with_faults(PROFILES[1], faults).await
}

/// Whether the running configuration of `fixture` has a line that contains `word`.
fn holds(fixture: &Fixture, word: &str) -> bool {
    fixture
        .handle()
        .running_config_text()
        .lines()
        .any(|line| line.contains(word))
}

/// A refused option line is the workflow's own error, and no line of the option is configured.
#[tokio::test]
async fn a_refused_option_line_leaves_nothing_behind() -> TestResult {
    for (refused, option, family) in [
        (
            "igmp downstream",
            SegmentOption::IgmpRole {
                interface: name("Bridge0")?,
                role: IgmpRole::Downstream,
                enabled: true,
            },
            "igmp",
        ),
        (
            "mdns reflector disable",
            SegmentOption::MdnsRelay { enabled: false },
            "reflector",
        ),
        (
            "pppoe pass",
            SegmentOption::PppoePass {
                wan: name("GigabitEthernet0/1")?,
                lan: name("Bridge0")?,
            },
            "pppoe",
        ),
    ] {
        let fixture = refusing(refused).await?;
        let mut changes = fixture.changes().await?;

        let outcome = options::apply(&mut changes, fixture.context(), &option).await;

        assert!(
            matches!(&outcome, Err(OptionError::Workflow(_))),
            "{refused}: {outcome:?}"
        );
        assert!(!holds(&fixture, family), "{refused}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A refused limit line leaves no limit behind: a client's, with its upload rate and its
/// schedule, the one of every unregistered client and a segment's.
#[tokio::test]
async fn a_refused_limit_line_leaves_no_limit_behind() -> TestResult {
    for refused in [
        "ip traffic-shape host",
        "ip traffic-shape unknown-host",
        "interface Bridge0 traffic-shape",
    ] {
        let fixture = refusing(refused).await?;
        let router = fixture.context();
        let shape = limit(5000)?
            .with_upstream(SpeedLimit::new(800)?)
            .with_schedule("night".parse()?);
        let plan = if refused.contains("host") && !refused.contains("unknown") {
            traffic_shape::plan_client(router, "02:00:00:00:44:01".parse()?, &shape).await?
        } else if refused.contains("unknown") {
            traffic_shape::plan_unregistered(router, &limit(5000)?).await?
        } else {
            let segment = SegmentLimit::new("Bridge0".parse()?, shape);
            traffic_shape::plan_segment(router, &segment).await?
        };
        let mut changes = fixture.changes().await?;

        let outcome = traffic_shape::apply(&mut changes, &plan).await;

        assert!(outcome.is_err(), "{refused}: {outcome:?}");
        assert!(!holds(&fixture, "traffic-shape"), "{refused}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A refused content-filter assignment leaves no assignment behind.
#[tokio::test]
async fn a_refused_filter_assignment_leaves_nothing_behind() -> TestResult {
    let fixture = refusing("dns-proxy filter assign").await?;
    let mut changes = fixture.changes().await?;
    let change = DnsChange::AssignInterfaceProfile {
        interface: "Bridge0".to_owned(),
        profile: "profile-1".to_owned(),
    };
    let spelled = dns::require_listed(fixture.context(), &change).await?;
    let request = dns::change_request(&dns::plan_change(fixture.context(), &spelled)?)?;

    let outcome = changes.apply_cli(request).await;

    assert!(outcome.is_err(), "{outcome:?}");
    assert!(!holds(&fixture, "filter assign"));
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}
