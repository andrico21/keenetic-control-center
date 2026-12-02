//! The recovery timer's read-backs against what a router reports of it.

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeResult, WorkflowError},
};
use kcc_domain::configuration::{
    MANAGEMENT_SECONDS, SafetyMode, SafetyNet,
    bracket::ArmedFate,
    recovery::{Failure, Fate},
};
use kcc_testkit::{FaultInjection, failsafe::FailSafeShape, model::Firmware};
use serde_json::{Value, json};

use crate::{
    harness::{Outcome, add, applied, seeded, warnings},
    support::{PROFILES, TestResult, TraceCapture},
};

/// The firmware lines whose manuals, not a router, say how they report the timer.
const MANUAL_LINES: [Firmware; 2] = [Firmware::V4_3, Firmware::V5_0];

/// The failure of an add that was meant to fail.
fn failed(outcome: Outcome) -> TestResult<Failure<WorkflowError>> {
    outcome
        .err()
        .ok_or_else(|| "the add succeeded under the fault".into())
}

/// Todo 32: a disarm the router acknowledges but does not apply is never believed done.
///
/// The router answers the disarm with success and still reports the timer armed. The add
/// is applied, the bracket reports the armed timer, the fake still holds it armed, and one
/// warning says that the read-back of `show last-change` did not show the disarm.
#[tokio::test]
async fn a_disarm_the_router_ignores_ends_armed_and_loud() -> TestResult {
    for firmware in PROFILES {
        let capture = TraceCapture::install();
        let fixture = seeded(
            firmware,
            FaultInjection::default().fail_safe_disarm_noop(true),
        )
        .await?;

        let failure = failed(add(&fixture).await?)?;

        assert_eq!(failure.outcome(), Fate::Armed(ArmedFate::Applied));
        assert!(fixture.handle().recovery_armed(), "{firmware}: still armed");
        let warned = warnings(&capture)?;
        assert_eq!(warned.len(), 1, "{firmware}: {warned:?}");
        for part in ["cause=\"not_applied\"", "read_back=\"show last-change\""] {
            assert!(warned.iter().all(|line| line.contains(part)), "{part}");
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 32: a router that reports only a boolean `active` keeps the rule of the manuals.
///
/// On the 4.3 and 5.0 lines, whose manuals name `active` and no `action`, an add arms the
/// timer, is applied and disarms it; an arm the router ignores sends nothing and leaves the
/// timer off; a disarm it ignores ends armed with one warning.
#[tokio::test]
async fn a_router_that_reports_only_active_keeps_the_boolean_rule() -> TestResult {
    for firmware in MANUAL_LINES {
        let active = || FaultInjection::default().fail_safe_shape(FailSafeShape::Active);

        let working = seeded(firmware, active()).await?;
        applied(add(&working).await?);
        assert!(!working.handle().recovery_armed(), "{firmware}: timer off");
        working.shutdown().await?;

        let silent = seeded(firmware, active().fail_safe_arm_noop(true)).await?;
        let refused = failed(add(&silent).await?)?;
        assert_eq!(refused.outcome(), Fate::NotApplied, "{firmware}");
        assert!(!silent.handle().recovery_armed(), "{firmware}: timer off");
        silent.shutdown().await?;

        let capture = TraceCapture::install();
        let ignored = seeded(firmware, active().fail_safe_disarm_noop(true)).await?;
        let loud = failed(add(&ignored).await?)?;
        assert_eq!(loud.outcome(), Fate::Armed(ArmedFate::Applied));
        assert!(ignored.handle().recovery_armed(), "{firmware}: still armed");
        assert_eq!(warnings(&capture)?.len(), 1, "{firmware}");
        ignored.shutdown().await?;
    }
    Ok(())
}

/// Every `fail-safe` object the matrix reads, and what a read of it concludes.
///
/// `Some(true)` is armed, `Some(false)` off and `None` unknown. `action` decides whenever
/// the router sends it, a boolean `active` decides only when it does not, and anything else
/// is unknown.
fn shapes() -> Vec<(Value, Option<bool>)> {
    vec![
        (json!({"action": "reboot", "time-left": 0_i32}), Some(true)),
        (json!({"action": "", "time-left": 0_i32}), Some(false)),
        (json!({"action": "reboot", "active": false}), Some(true)),
        (json!({"action": "", "active": true}), Some(false)),
        (json!({"active": true}), Some(true)),
        (json!({"active": false}), Some(false)),
        (json!({"active": true, "remaining": 55_i32}), Some(true)),
        (json!({"active": "true"}), None),
        (json!({"active": "yes"}), None),
        (json!({"active": 1_i32}), None),
        (json!({"active": 0_i32}), None),
        (json!({"active": null}), None),
        (json!({"active": []}), None),
        (json!({"remaining": 9_i32}), None),
        (json!({}), None),
        (json!({"action": null, "active": true}), None),
        (json!({"action": null, "active": false}), None),
        (json!({"action": 1_i32, "active": true}), None),
        (json!({"action": true, "active": true}), None),
        (json!({"action": false, "active": false}), None),
        (json!({"action": {}, "active": true}), None),
        (json!({"action": [], "active": false}), None),
        (json!(null), None),
        (json!("reboot"), None),
        (json!([]), None),
    ]
}

/// Whether a read-back accepted: `Ok`, or refused by its own verification; any other
/// failure is not a verdict.
fn accepted(result: Result<CliChangeResult, WorkflowError>) -> TestResult<bool> {
    match result {
        Ok(_) => Ok(true),
        Err(WorkflowError::VerificationFailed { field: _ }) => Ok(false),
        Err(error) => Err(format!("not a read-back verdict: {error}").into()),
    }
}

/// Todo 32: the timer is never believed armed or disarmed on an answer that does not say so.
///
/// For every shape of `shapes` on the 4.3, 5.0 and 5.1 lines, the arm and the keep-alive
/// read-backs accept exactly an armed timer and the disarm read-back exactly a timer that
/// is off: never a false armed, never a false disarmed.
#[tokio::test]
async fn the_timer_read_backs_accept_only_what_the_router_says() -> TestResult {
    for firmware in PROFILES.into_iter().chain([Firmware::V5_0]) {
        for (shape, armed) in shapes() {
            let faults =
                FaultInjection::default().fail_safe_shape(FailSafeShape::Fixed(shape.clone()));
            let fixture = seeded(firmware, faults).await?;
            let router = fixture.context();
            let permission = Permission::ManageUsers;
            let mut changes = fixture.changes().await?;

            let arm = SafetyNet::arm(
                &mut changes,
                router,
                SafetyMode::Router,
                MANAGEMENT_SECONDS,
                permission,
            )
            .await;
            let keep = SafetyNet::keep_alive(&mut changes, router, permission).await;
            let disarm =
                SafetyNet::disarm(&mut changes, router, SafetyMode::Router, permission).await;

            let verdicts = (accepted(arm)?, accepted(keep)?, accepted(disarm)?);
            let expected = (
                armed == Some(true),
                armed == Some(true),
                armed == Some(false),
            );
            assert_eq!(verdicts, expected, "{firmware}: {shape}");
            drop(changes);
            fixture.shutdown().await?;
        }
    }
    Ok(())
}
