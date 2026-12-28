//! Registry coverage of the configuration domain: saving and committing change state, and
//! the native fail-safe timer rejecting a no-op.

use kcc_app::{
    saved_state::{self, SavedState},
    workflow::{ChangeResult, WorkflowError},
};
use kcc_domain::{
    configuration::{SafetyMode, SafetyNet},
    system,
};
use kcc_testkit::{FaultInjection, bracket::Recovery, model::Firmware};

use crate::support::{Fixture, TestResult};

/// Exercises save/commit state transitions and the native timer's no-op rejection.
pub(super) async fn check(firmware: Firmware, op: &str) -> TestResult {
    let faulted = matches!(op, "fail_safe_arm" | "fail_safe_keep_alive");
    let faults = if faulted {
        FaultInjection::default()
            .silent_noop_path(Recovery::FailSafeTimer.arm())
            .silent_noop_path("system configuration fail-safe keep-alive")
    } else {
        FaultInjection::default()
    };
    let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
    let mut changes = fixture.changes().await?;
    match op {
        "save" | "fail_safe_commit" => {
            let plan = system::plan_description(fixture.context(), "coverage67")?;
            let _applied: ChangeResult = changes.apply(system::change_request(&plan)?).await?;
            if op == "save" {
                changes.save().await?;
            } else {
                changes.commit().await?;
            }
            assert_eq!(
                saved_state::read(&fixture.context().client).await,
                SavedState::Saved,
                "explicit persistence must clear the unsaved state"
            );
        }
        "fail_safe_arm" => {
            let result = SafetyNet::arm(
                &mut changes,
                fixture.context(),
                SafetyMode::Router,
                300,
                SafetyNet::CONTROL_PERMISSION,
            )
            .await;
            assert!(
                matches!(result, Err(WorkflowError::VerificationFailed { field: _ })),
                "timer no-op escaped verification: {result:?}"
            );
        }
        "fail_safe_keep_alive" => {
            let result = SafetyNet::keep_alive(
                &mut changes,
                fixture.context(),
                SafetyNet::CONTROL_PERMISSION,
            )
            .await;
            assert!(
                matches!(result, Err(WorkflowError::VerificationFailed { field: _ })),
                "timer no-op escaped verification: {result:?}"
            );
        }
        _ => return Err("uncovered configuration operation".into()),
    }
    drop(changes);
    fixture.shutdown().await
}
