//! Speed limits: the limit of one client, of every unregistered client and of one segment.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "traffic_shape/complete_line.rs"]
mod complete_line;
#[path = "traffic_shape/guards.rs"]
mod guards;
#[path = "traffic_shape/last_row.rs"]
mod last_row;
#[path = "traffic_shape/risk.rs"]
mod risk;
#[path = "traffic_shape/rows.rs"]
mod rows;
#[path = "traffic_shape/segments.rs"]
mod segment_limits;
mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    traffic_shape::{
        self,
        model::{Shape, SpeedLimit},
    },
};
use kcc_rci::ObjectName;
use kcc_testkit::FaultInjection;

use crate::support::{Fixture, PROFILES, TestResult};

/// A limit of `kilobits` for both directions.
fn limit(kilobits: u32) -> TestResult<Shape> {
    Ok(Shape::new(SpeedLimit::new(kilobits)?))
}

/// The lines of the running configuration that mention a limit, trimmed.
fn limit_lines(running: &str) -> Vec<String> {
    running
        .lines()
        .map(str::trim)
        .filter(|line| line.contains("traffic-shape"))
        .map(str::to_owned)
        .collect()
}

/// The `no` lines the router was sent, in order.
fn removals(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(|record| {
            record
                .commands()
                .flatten()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|line| line.starts_with("no "))
        .collect()
}

/// Todo 44 (B4): a client's limit is written as one line naming its MAC address and read back
/// from its own row, the neighbour's row staying as it was.
#[tokio::test]
async fn a_client_limit_is_written_by_mac_and_read_back_from_its_own_row() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("ip traffic-shape host 02:00:00:00:44:02 rate 2000")
        );
        let mut changes = fixture.changes().await?;

        let plan = traffic_shape::plan_client(
            fixture.context(),
            "02:00:00:00:44:01".parse()?,
            &limit(5000)?,
        )
        .await?;
        drop(traffic_shape::apply(&mut changes, &plan).await?);

        assert_eq!(
            limit_lines(&fixture.handle().running_config_text()),
            [
                "ip traffic-shape host 02:00:00:00:44:02 rate 2000",
                "ip traffic-shape host 02:00:00:00:44:01 rate 5000"
            ],
            "{firmware:?}"
        );
        let shapes = traffic_shape::read_shapes(fixture.context()).await?;
        let rows: Vec<_> = shapes
            .hosts
            .iter()
            .map(|row| (row.mac.clone().unwrap_or_default(), row.limit.rate))
            .collect();
        assert_eq!(
            rows,
            [
                ("02:00:00:00:44:02".to_owned(), Some(2000)),
                ("02:00:00:00:44:01".to_owned(), Some(5000))
            ]
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B4): a neighbour's row with the very same rate never satisfies the read-back of
/// the client that was written: a router that acknowledges the line and keeps nothing fails it.
#[tokio::test]
async fn a_neighbours_row_with_the_same_rate_never_stands_in_for_the_written_one() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        assert!(
            fixture
                .handle()
                .configure("ip traffic-shape host 02:00:00:00:44:02 rate 5000")
        );
        let mut changes = fixture.changes().await?;
        let plan = traffic_shape::plan_client(
            fixture.context(),
            "02:00:00:00:44:01".parse()?,
            &limit(5000)?,
        )
        .await?;

        let outcome = traffic_shape::apply(&mut changes, &plan).await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B4): setting a client's limit again changes its row in place, never adds a second.
#[tokio::test]
async fn a_client_limit_is_changed_in_place() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;
        let mac = "02:00:00:00:44:01";
        for kilobits in [5000, 8000] {
            let plan =
                traffic_shape::plan_client(fixture.context(), mac.parse()?, &limit(kilobits)?)
                    .await?;
            drop(traffic_shape::apply(&mut changes, &plan).await?);
        }

        assert_eq!(
            limit_lines(&fixture.handle().running_config_text()),
            ["ip traffic-shape host 02:00:00:00:44:01 rate 8000"],
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B4): the upload rate and the schedule of a client's limit reach the router as the
/// catalog's words and are verified with the line.
#[tokio::test]
async fn an_asymmetric_scheduled_client_limit_keeps_its_words() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;
        let shape = limit(8000)?
            .with_upstream(SpeedLimit::new(1000)?)
            .with_schedule("night".parse()?);
        let plan =
            traffic_shape::plan_client(fixture.context(), "02:00:00:00:44:01".parse()?, &shape)
                .await?;

        drop(traffic_shape::apply(&mut changes, &plan).await?);

        assert_eq!(
            limit_lines(&fixture.handle().running_config_text()),
            ["ip traffic-shape host 02:00:00:00:44:01 rate 8000 asymmetric 1000 schedule night"],
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B4): removing one client's limit sends one `no` line naming its MAC address, the
/// neighbour's row stays, and the read-back finds the row gone.
#[tokio::test]
async fn a_client_limit_removal_takes_only_its_own_row_and_is_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for mac in ["02:00:00:00:44:01", "02:00:00:00:44:02"] {
            assert!(
                fixture
                    .handle()
                    .configure(&format!("ip traffic-shape host {mac} rate 5000"))
            );
        }
        let mut changes = fixture.changes().await?;

        let plan =
            traffic_shape::plan_remove_client(fixture.context(), "02:00:00:00:44:01".parse()?)
                .await?;
        drop(traffic_shape::apply(&mut changes, &plan).await?);

        assert_eq!(
            removals(&fixture),
            ["no ip traffic-shape host 02:00:00:00:44:01"],
            "{firmware:?}"
        );
        assert_eq!(
            limit_lines(&fixture.handle().running_config_text()),
            ["ip traffic-shape host 02:00:00:00:44:02 rate 5000"]
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B4): a removal the router acknowledges but does not apply is reported as not
/// applied, also while a neighbour's row is listed.
#[tokio::test]
async fn a_client_limit_the_router_keeps_fails_its_removal() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        for mac in ["02:00:00:00:44:01", "02:00:00:00:44:02"] {
            assert!(
                fixture
                    .handle()
                    .configure(&format!("ip traffic-shape host {mac} rate 5000"))
            );
        }
        let mut changes = fixture.changes().await?;
        let plan =
            traffic_shape::plan_remove_client(fixture.context(), "02:00:00:00:44:01".parse()?)
                .await?;

        let outcome = traffic_shape::apply(&mut changes, &plan).await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B4): removing a limit the router does not keep is a typed refusal that sends
/// nothing, for a client, for every unregistered client and for a segment.
#[tokio::test]
async fn removing_a_limit_that_is_not_there_is_refused_before_anything_is_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("ip traffic-shape host 02:00:00:00:44:02 rate 5000")
        );
        let router = fixture.context();
        let bridge: ObjectName = "Bridge0".parse()?;

        let client = traffic_shape::plan_remove_client(router, "02:00:00:00:44:09".parse()?).await;
        let unregistered = traffic_shape::plan_remove_unregistered(router).await;
        let segment = traffic_shape::plan_remove_segment(router, &bridge).await;

        for refused in [client, unregistered, segment] {
            assert!(
                matches!(refused, Err(DomainError::ItemAbsent)),
                "{firmware:?}: {refused:?}"
            );
        }
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
        fixture.shutdown().await?;
    }
    Ok(())
}
