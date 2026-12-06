//! The removal of a client's limit when its row is the last one.
//!
//! The router may drop the whole `traffic-shape` node with it, and that is not a failed
//! removal.

use kcc_app::workflow::WorkflowError;
use kcc_domain::traffic_shape;
use kcc_testkit::FaultInjection;
use serde_json::{Value, json};

use crate::{
    limit_lines, removals,
    support::{Fixture, PROFILES, TestResult},
};

/// The client whose limit is removed.
const TARGET: &str = "02:00:00:00:44:01";

/// A client whose limit stays.
const OTHER: &str = "02:00:00:00:44:02";

/// A row of `show rc ip traffic-shape host`.
fn row(mac: &str) -> Value {
    json!({"mac": mac, "rate": 5000_u32})
}

/// Todo 44 (B4): removing the only client limit succeeds and leaves nothing listed, though the
/// router's `ip` node has no `traffic-shape` member any more once the last row is gone.
#[tokio::test]
async fn the_only_client_limit_is_removed_and_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure(&format!("ip traffic-shape host {TARGET} rate 5000"))
        );
        let mut changes = fixture.changes().await?;
        let plan = traffic_shape::plan_remove_client(fixture.context(), TARGET.parse()?).await?;

        let outcome = traffic_shape::apply(&mut changes, &plan).await;

        assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        assert_eq!(
            removals(&fixture),
            [format!("no ip traffic-shape host {TARGET}")]
        );
        assert_eq!(
            limit_lines(&fixture.handle().running_config_text()),
            Vec::<String>::new()
        );
        let shapes = traffic_shape::read_shapes(fixture.context()).await?;
        assert_eq!(shapes.hosts.len(), 0, "{firmware:?}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B4): a removal is verified by the row being gone, in every shape a router shows it.
///
/// The `ip` node without it, an empty `traffic-shape` node, an empty list, a list of other
/// clients and only the unregistered limit all verify it; the read-back fails while the row is
/// still listed, alone or beside another client's.
#[tokio::test]
async fn a_removal_is_verified_by_the_row_being_gone_in_every_shape_and_only_then() -> TestResult {
    let forms: [(&str, &str, Value, bool); 7] = [
        ("the ip node left empty", "/ip", json!({}), true),
        (
            "an empty traffic-shape node",
            "/ip/traffic-shape",
            json!({}),
            true,
        ),
        (
            "an empty host list",
            "/ip/traffic-shape",
            json!({"host": []}),
            true,
        ),
        (
            "another client's row",
            "/ip/traffic-shape",
            json!({"host": [row(OTHER)]}),
            true,
        ),
        (
            "only the unregistered limit",
            "/ip/traffic-shape",
            json!({"unknown-host": {"rate": 5000_u32}}),
            true,
        ),
        (
            "the row alone",
            "/ip/traffic-shape",
            json!({"host": [row(TARGET)]}),
            false,
        ),
        (
            "the row beside another client's",
            "/ip/traffic-shape",
            json!({"host": [row(OTHER), row(TARGET)]}),
            false,
        ),
    ];
    for (label, pointer, shown, verifies) in forms {
        let planning = Fixture::spawn(PROFILES[1]).await?;
        assert!(
            planning
                .handle()
                .configure(&format!("ip traffic-shape host {TARGET} rate 5000"))
        );
        let plan = traffic_shape::plan_remove_client(planning.context(), TARGET.parse()?).await?;
        let faults = FaultInjection::default().rc_override(pointer, shown);
        let router = Fixture::spawn_with_faults(PROFILES[1], faults).await?;
        let mut changes = router.changes().await?;

        let outcome = traffic_shape::apply(&mut changes, &plan).await;

        if verifies {
            assert!(outcome.is_ok(), "{label}: {outcome:?}");
        } else {
            assert!(
                matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                "{label}: {outcome:?}"
            );
        }
        drop(changes);
        router.shutdown().await?;
        planning.shutdown().await?;
    }
    Ok(())
}
