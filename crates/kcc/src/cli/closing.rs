//! What the CLI reports for the closing step of a recovery bracket.

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, WorkflowError, fail_safe},
};
use kcc_domain::{
    RouterCtx,
    configuration::{
        SafetyMode,
        bracket::ArmedFate,
        close::{Close, Closed, close},
        recovery,
    },
};
use kcc_i18n::keys;

use super::{
    exit::{Exit, Failure},
    output::Out,
};

/// Notes that the router's fail-safe mode is still on, with the command that turns it off:
/// a rollback and a user's own commit leave the setting.
pub(crate) fn stays_on(out: Out) {
    out.note(&out.tr(keys::CLI_FAILSAFE_MODE_STAYS_ON, &[]));
}

/// Notes a persisted configuration and maps a failed closing step to its outcome.
///
/// # Errors
///
/// Returns the saved-but-armed, committed-but-not-saved, disarm-failed or still-armed
/// failure of `step`.
pub(crate) fn reported(
    out: Out,
    step: Close,
    result: Result<Closed, recovery::Failure<WorkflowError>>,
) -> Result<Closed, Failure> {
    let saved = match &result {
        Ok(closed) => closed.saved,
        Err(error) => {
            matches!(step, Close::Save | Close::Commit) && error.applied() && error.is_armed()
        }
    };
    if saved {
        out.note(&out.tr(keys::CLI_SAVED, &[]));
    }
    result.map_err(|error| {
        let (applied, armed) = (error.applied(), error.is_armed());
        let source = Failure::from(error.into_source());
        match (step, applied, armed) {
            (Close::Save | Close::Commit, true, true) => {
                Failure::armed(Exit::Router, ArmedFate::Saved)
            }
            (Close::Save | Close::Commit, true, false) => {
                Failure::headline_only(Exit::Router, keys::MIGRATE_COMMITTED_NOT_SAVED)
            }
            (_, true, true) => Failure::armed(source.exit(), ArmedFate::Applied),
            (_, false, true) => Failure::armed(source.exit(), ArmedFate::Unknown),
            (_, _, false) => source,
        }
    })
}

/// Ends by `step` a run that another process left, under `timer`, the timer `--fail-safe`
/// says it armed.
///
/// Nothing stays connected after a rollback's restart, so the run's fail-safe mode is
/// turned off (and read back) first and the router is then rebooted into its saved
/// configuration. A mode that is on without `--fail-safe` is named with the command that
/// turns it off.
///
/// # Errors
///
/// As [`reported`].
// NOT cancel-safe: a disarm, save or reboot sent to the router may finish without its report.
pub(crate) async fn end_left_run(
    out: Out,
    changes: &mut ChangeSet,
    router: &RouterCtx,
    timer: Option<SafetyMode>,
    (step, permission): (Close, Permission),
) -> Result<Closed, Failure> {
    if timer.is_none() && fail_safe::armed(&changes.baseline().fail_safe) == Some(true) {
        stays_on(out);
    }
    let left = match (step, timer) {
        (Close::Rollback, Some(mode @ SafetyMode::Router)) => {
            let off = (Close::KeepUnsaved, permission);
            // A refused disarm leaves the router as it was: nothing is rolled back.
            let _: Closed = close(changes, router, Some(mode), off)
                .await
                .map_err(|refused| {
                    let exit = Failure::from(refused.into_source()).exit();
                    Failure::armed(exit, ArmedFate::Unknown)
                })?;
            None
        }
        _ => timer,
    };
    reported(
        out,
        step,
        close(changes, router, left, (step, permission)).await,
    )
}
