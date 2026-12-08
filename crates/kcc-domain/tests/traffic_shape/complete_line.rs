//! A limit is read back as the complete line it was planned as, with the rows beside it.
//!
//! The running-configuration check of a line is satisfied by any longer configured line that
//! begins with the same words, so a set request that is shorter than the configured row proves
//! nothing, and a router that drops the rows beside the change verifies it.

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    ChangeOp, RouterCtx,
    traffic_shape::{self, model::SegmentLimit},
};
use kcc_testkit::FaultInjection;

use crate::{
    limit,
    support::{Fixture, PROFILES, TestResult},
};

/// The client the limits name.
const TARGET: &str = "02:00:00:00:44:01";

/// A client whose limit stays.
const OTHER: &str = "02:00:00:00:44:02";

/// The three kinds of limit.
#[derive(Clone, Copy, Debug)]
enum Kind {
    /// A client's limit, by MAC address.
    Client,
    /// The limit of every unregistered client.
    Unregistered,
    /// The limit of the segment `Bridge0`.
    Segment,
}

impl Kind {
    /// The limit's line without its rate: the words that name it.
    fn name(self) -> String {
        match self {
            Self::Client => format!("ip traffic-shape host {TARGET}"),
            Self::Unregistered => "ip traffic-shape unknown-host".to_owned(),
            Self::Segment => "interface Bridge0 traffic-shape".to_owned(),
        }
    }

    /// The line of another limit of the same family, which a change must leave alone.
    fn neighbour(self) -> String {
        match self {
            Self::Client | Self::Unregistered => format!("ip traffic-shape host {OTHER} rate 2000"),
            Self::Segment => "interface Bridge1 traffic-shape rate 3000".to_owned(),
        }
    }

    /// The line of another limit of the same family that holds the words of a 5000 limit and
    /// more, which a change of this limit must not take for a stale version of its own row.
    fn longer_neighbour(self) -> String {
        match self {
            Self::Client | Self::Unregistered => {
                format!("ip traffic-shape host {OTHER} rate 5000 asymmetric 800")
            }
            Self::Segment => "interface Bridge1 traffic-shape rate 5000 asymmetric 800".to_owned(),
        }
    }

    /// Plans the limit of `kilobits`.
    async fn set(self, router: &RouterCtx, kilobits: u32) -> TestResult<ChangeOp> {
        match self {
            Self::Client => {
                Ok(traffic_shape::plan_client(router, TARGET.parse()?, &limit(kilobits)?).await?)
            }
            Self::Unregistered => {
                Ok(traffic_shape::plan_unregistered(router, &limit(kilobits)?).await?)
            }
            Self::Segment => {
                let segment = SegmentLimit::new("Bridge0".parse()?, limit(kilobits)?);
                Ok(traffic_shape::plan_segment(router, &segment).await?)
            }
        }
    }

    /// Plans removing the limit.
    async fn remove(self, router: &RouterCtx) -> TestResult<ChangeOp> {
        match self {
            Self::Client => Ok(traffic_shape::plan_remove_client(router, TARGET.parse()?).await?),
            Self::Unregistered => Ok(traffic_shape::plan_remove_unregistered(router).await?),
            Self::Segment => {
                Ok(traffic_shape::plan_remove_segment(router, &"Bridge0".parse()?).await?)
            }
        }
    }
}

/// The running configuration `text` without any limit line, then with the limit lines `kept`:
/// a segment's under the context line of its interface, the others at the end.
fn with_limits(text: &str, kept: &[String]) -> String {
    let mut shown: Vec<String> = text
        .lines()
        .filter(|line| !line.contains("traffic-shape"))
        .map(str::to_owned)
        .collect();
    for line in kept {
        let context = line
            .strip_prefix("interface ")
            .and_then(|rest| rest.split_once(' '));
        match context {
            Some((name, tail)) => {
                let at = shown
                    .iter()
                    .position(|shown_line| shown_line.trim_end() == format!("interface {name}"));
                shown.insert(
                    at.map_or(shown.len(), |index| index.saturating_add(1)),
                    format!(" {tail}"),
                );
            }
            None => shown.push(line.clone()),
        }
    }
    format!("{}\n", shown.join("\n"))
}

/// Lesson 6: a shorter limit over a longer configured row is not verified by a router that
/// acknowledges the line and keeps the row it had.
#[tokio::test]
async fn a_shorter_limit_is_not_verified_while_the_router_keeps_the_longer_row() -> TestResult {
    for firmware in PROFILES {
        for (kind, longer) in [
            (Kind::Client, "rate 5000 asymmetric 800"),
            (Kind::Client, "rate 5000 schedule night"),
            (Kind::Unregistered, "rate 5000 asymmetric 800"),
            (Kind::Segment, "rate 5000 asymmetric 800"),
            (Kind::Segment, "rate 5000 schedule night"),
        ] {
            let faults = FaultInjection::default().silent_noop_path("parse");
            let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
            assert!(
                fixture
                    .handle()
                    .configure(&format!("{} {longer}", kind.name()))
            );
            let plan = kind.set(fixture.context(), 5000).await?;
            let mut changes = fixture.changes().await?;

            let outcome = traffic_shape::apply(&mut changes, &plan).await;

            assert!(
                matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                "{firmware:?} {kind:?} {longer}: {outcome:?}"
            );
            drop(changes);
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// Lesson 6: a set or a removal is not verified by a router that drops the limit of a
/// neighbour with it: the other rows of the family must stay.
#[tokio::test]
async fn a_router_that_drops_a_neighbours_limit_does_not_verify_the_change() -> TestResult {
    for firmware in PROFILES {
        for kind in [Kind::Client, Kind::Unregistered, Kind::Segment] {
            for removing in [false, true] {
                let planner = Fixture::spawn(firmware).await?;
                let own = format!("{} rate 5000", kind.name());
                for line in [kind.neighbour(), own.clone()] {
                    assert!(planner.handle().configure(&line), "{line}");
                }
                let plan = if removing {
                    kind.remove(planner.context()).await?
                } else {
                    kind.set(planner.context(), 5000).await?
                };
                let kept: Vec<String> = if removing { Vec::new() } else { vec![own] };
                let shown = with_limits(&planner.handle().running_config_text(), &kept);
                let faults = FaultInjection::default()
                    .config_answers_text("running-config.txt", shown.clone());
                let applier = Fixture::spawn_with_faults(firmware, faults).await?;
                let mut changes = applier.changes().await?;

                let outcome = traffic_shape::apply(&mut changes, &plan).await;

                assert!(
                    matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                    "{firmware:?} {kind:?} removing={removing}: {outcome:?}\n{shown}"
                );
                drop(changes);
                applier.shutdown().await?;
                planner.shutdown().await?;
            }
        }
    }
    Ok(())
}

/// A neighbour's longer limit is not a stale version of the row that is set.
///
/// Another client's or segment's limit that holds the words of the set row and more is that
/// neighbour's own row: a router that replaces the row and keeps the neighbour verifies the
/// change.
#[tokio::test]
async fn a_neighbours_longer_limit_is_not_a_stale_version_of_the_row_that_is_set() -> TestResult {
    for firmware in PROFILES {
        for kind in [Kind::Client, Kind::Unregistered, Kind::Segment] {
            let fixture = Fixture::spawn(firmware).await?;
            let own = format!("{} rate 4000", kind.name());
            for line in [kind.longer_neighbour(), own] {
                assert!(fixture.handle().configure(&line), "{line}");
            }
            let plan = kind.set(fixture.context(), 5000).await?;
            let mut changes = fixture.changes().await?;

            let outcome = traffic_shape::apply(&mut changes, &plan).await;

            assert!(outcome.is_ok(), "{firmware:?} {kind:?}: {outcome:?}");
            let running = fixture.handle().running_config_text();
            assert!(running.contains("asymmetric 800"), "{kind:?}: {running}");
            assert!(running.contains("rate 5000"), "{kind:?}: {running}");
            assert!(!running.contains("rate 4000"), "{kind:?}: {running}");
            drop(changes);
            fixture.shutdown().await?;
        }
    }
    Ok(())
}
