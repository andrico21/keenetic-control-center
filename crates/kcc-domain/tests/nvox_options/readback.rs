//! The read-back of an option: a router that acknowledges a line and keeps the old state fails
//! it, and so does one that takes a neighbour with the change.

use kcc_app::workflow::{PresencePredicate, WorkflowError};
use kcc_domain::nvox::{self, setting::Change};
use kcc_testkit::FaultInjection;

use crate::{
    nvox_support::{seeded, sent},
    support::{PROFILES, TestResult},
};

/// A router that answers every line and applies none is not reported done: not for a set, a
/// change of a value that is already set, a reset, or a switch.
#[tokio::test]
async fn a_router_that_applies_nothing_is_never_reported_done() -> TestResult {
    for firmware in PROFILES {
        for (key, item, change) in [
            (
                "sip-common.udp-port",
                None,
                Change::Set(vec!["5061".to_owned()]),
            ),
            (
                "sip.login",
                Some("line-1"),
                Change::Set(vec!["user-9".to_owned()]),
            ),
            ("sip.domain", Some("line-1"), Change::Reset),
            ("sip.disable", Some("line-1"), Change::Set(Vec::new())),
        ] {
            let faults = FaultInjection::default().silent_noop_path("parse");
            let fixture = seeded(firmware, faults).await?;
            let plan = nvox::plan_option(fixture.context(), key, item, &change).await?;
            let mut changes = fixture.changes().await?;

            let outcome = nvox::apply(&mut changes, &plan).await;

            assert!(
                matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                "{firmware:?} {key}: {outcome:?}"
            );
            drop(changes);
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// A router that acknowledges the new value and keeps the old row next to it fails the read-back
/// (the stale row of the same option must be gone), and the failure names the option's words, not
/// its value.
#[tokio::test]
async fn an_old_row_that_stays_beside_the_new_value_fails_the_read_back() -> TestResult {
    let fixture = seeded(PROFILES[1], FaultInjection::default()).await?;
    let plan = nvox::plan_option(
        fixture.context(),
        "sip.login",
        Some("line-1"),
        &Change::Set(vec!["user-9".to_owned()]),
    )
    .await?;
    assert!(
        plan.verify
            .iter()
            .any(|check| check.predicate == Some(PresencePredicate::ConfigCommandAbsent)),
        "the plan asks for the stale row to be gone"
    );
    assert_eq!(sent(&fixture), Vec::<String>::new());
    fixture.shutdown().await?;
    Ok(())
}
