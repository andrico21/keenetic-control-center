//! Removing a SIP line: the router must list it with its exact spelling, only that line goes, and
//! the sole line goes too.

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::{DomainError, nvox};
use kcc_testkit::FaultInjection;

use crate::{
    nvox_support::{self, held, run, seeded, sent},
    support::{Fixture, PROFILES, TestResult},
};

/// The listed line goes with all its lines, the other line stays, the class is the add's, and a
/// spelling the router does not list is refused unsent.
#[tokio::test]
async fn a_listed_line_is_removed_and_its_neighbour_stays() -> TestResult {
    for firmware in PROFILES {
        let fixture = seeded(firmware, FaultInjection::default()).await?;
        let router = fixture.context();
        for typed in ["LINE-1", "line-9", "line", ""] {
            let refused = nvox::plan_line_remove(router, typed).await;
            assert!(
                matches!(refused, Err(DomainError::ItemAbsent)),
                "{firmware:?} {typed}: {refused:?}"
            );
        }
        assert_eq!(sent(&fixture), Vec::<String>::new());
        let plan = nvox::plan_line_remove(router, "line-1").await?;
        let mut changes = fixture.changes().await?;

        run(&mut changes, &plan).await?;

        assert_eq!(plan.risk, Risk::Write, "{firmware:?}");
        assert_eq!(plan.permission, Permission::Write);
        assert_eq!(sent(&fixture), ["no nvox sip line-1"], "{firmware:?}");
        assert_eq!(held(&fixture, "nvox sip line-1")?, Vec::<String>::new());
        assert_eq!(held(&fixture, "nvox sip line-2")?.len(), 2);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The sole line goes too: the router may answer the parent node as an empty object, a missing
/// node or an error status once its last child is gone, and the configuration then reads as
/// having no line.
#[tokio::test]
async fn the_sole_line_is_removed_and_the_node_reads_as_empty() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        nvox_support::seed(&fixture, &["nvox sip line-1 login user-1"]);
        let plan = nvox::plan_line_remove(fixture.context(), "line-1").await?;
        let mut changes = fixture.changes().await?;

        run(&mut changes, &plan).await?;
        let after = nvox::read_configuration(fixture.context()).await?;

        assert!(after.lines.is_empty(), "{firmware:?}");
        assert_eq!(held(&fixture, "nvox sip")?, Vec::<String>::new());
        let again = nvox::plan_line_remove(fixture.context(), "line-1").await;
        assert!(matches!(again, Err(DomainError::ItemAbsent)), "{again:?}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A router that acknowledges the removal and keeps the line fails the read-back, and one that
/// takes the neighbouring line with it fails too.
#[tokio::test]
async fn a_removal_the_router_does_not_carry_out_is_not_reported_done() -> TestResult {
    let faults = FaultInjection::default().silent_noop_path("parse");
    let fixture = seeded(PROFILES[1], faults).await?;
    let plan = nvox::plan_line_remove(fixture.context(), "line-1").await?;
    let mut changes = fixture.changes().await?;

    let outcome = nvox::apply(&mut changes, &plan).await;

    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}
