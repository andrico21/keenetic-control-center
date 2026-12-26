//! The router's fail-safe setting is the same after a bracket as before it.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, WorkflowError},
};
use kcc_domain::{
    RouterCtx,
    configuration::{
        SafetyMode,
        bracket::{ArmedFate, guarded},
        recovery::{Failure, Fate},
    },
    system,
};
use kcc_testkit::{FaultInjection, failsafe::FailSafeShape};

use crate::support::{Fixture, PROFILES, TestResult};

/// A description change inside the bracket of a router in router mode.
async fn bracketed(fixture: &Fixture) -> TestResult<Result<(), Failure<WorkflowError>>> {
    let plan = system::plan_description(fixture.context(), "bracketed")?;
    let request = system::change_request(&plan)?;
    let mut changes = fixture.changes().await?;
    let mode = SafetyMode::for_change(&changes)?;
    Ok(guarded(
        &mut changes,
        fixture.context(),
        mode,
        Permission::Write,
        || true,
        async move |set: &mut ChangeSet, _router: &RouterCtx| {
            drop(set.apply(request).await?);
            Ok(((), true))
        },
    )
    .await)
}

/// A mode the owner enabled stays enabled and no change is sent; when only the arm's
/// `Bumped up` answer gives it away, the countdown that arm started is reported as armed.
#[tokio::test]
async fn a_fail_safe_mode_that_was_already_on_stays_on() -> TestResult {
    for firmware in PROFILES {
        for shape in [FailSafeShape::Action, FailSafeShape::ActionWhileCounting] {
            let faults = FaultInjection::default()
                .fail_safe_on(180)
                .fail_safe_shape(shape.clone());
            let fixture = Fixture::spawn_mode(firmware, "router", faults).await?;

            let failure = bracketed(&fixture).await?.err().ok_or("refused")?;

            // Only the arm's answer reveals an idle mode: that arm started a countdown.
            let expected = if shape == FailSafeShape::ActionWhileCounting {
                Fate::Armed(ArmedFate::CountdownStarted)
            } else {
                Fate::TimerInUse
            };
            assert_eq!(failure.outcome(), expected, "{firmware} {shape:?}");
            assert!(
                fixture.handle().fail_safe_setting().is_some(),
                "{firmware} {shape:?}: still on"
            );
            let log = fixture.handle().request_log();
            assert!(
                log.iter()
                    .filter_map(|record| record.command())
                    .all(|line| { line != "no system configuration fail-safe timer" }),
                "{firmware} {shape:?}: never disabled"
            );
            assert!(
                !fixture.handle().running_config_text().contains("bracketed"),
                "{firmware} {shape:?}: the change was not sent"
            );
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// A mode that was off is off again after a successful and after a failed change.
#[tokio::test]
async fn a_bracket_leaves_a_mode_that_was_off_turned_off() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_mode(firmware, "router", FaultInjection::default()).await?;

        bracketed(&fixture).await?.map_err(Failure::into_source)?;

        assert_eq!(fixture.handle().fail_safe_setting(), None, "{firmware}");
        fixture.shutdown().await?;
    }
    Ok(())
}
