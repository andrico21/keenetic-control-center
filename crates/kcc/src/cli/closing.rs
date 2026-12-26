//! What the CLI reports for the closing step of a recovery bracket.

use kcc_app::{
    jobs::{JobError, JobRunner},
    permissions::Permission,
    workflow::{ChangeSet, WorkflowError, fail_safe},
};
use kcc_domain::{
    RouterCtx,
    configuration::{
        SafetyMode,
        bracket::ArmedFate,
        close::{Close, Closed, close},
        read_last_change, recovery,
    },
};
use kcc_i18n::keys;

use super::{
    exit::{Exit, Failure, Outcome},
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

/// The persisted job whose record says whether the run `id` left its timer running.
pub(crate) struct Run<'runner> {
    /// The job store.
    runner: &'runner JobRunner,
    /// The run's job id.
    id: String,
}

impl<'runner> Run<'runner> {
    /// The run of job `id` in `runner`.
    pub(crate) const fn new(runner: &'runner JobRunner, id: String) -> Self {
        Self { runner, id }
    }

    /// The run's job id.
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// Whether the run's record says it left its timer running.
    ///
    /// # Errors
    ///
    /// Returns the missing record or the state failure.
    pub(crate) fn left_timer(&self) -> Result<bool, JobError> {
        self.runner
            .get(&self.id)
            .map(|record| record.recovery_timer)
    }

    /// Waits until the run's job ended and its final record is written.
    // cancel-safe: it only waits.
    pub(crate) async fn ended(&self) {
        self.runner.ended(&self.id).await;
    }

    /// Records whether the run's timer is left running; a record that cannot be written
    /// is logged, and a later finish then reports the router's state instead.
    pub(crate) fn timer_left(&self, running: bool) {
        if let Err(error) = self.runner.set_recovery_timer(&self.id, running) {
            tracing::warn!(%error, run = %self.id, "the run's timer state was not recorded");
        }
    }
}

/// Says what a finish that turns no timer off leaves: the running countdown, else the mode.
///
/// # Errors
///
/// Returns the failure of the router read.
// NOT cancel-safe: it may sign in first; apart from that, one read.
async fn say_left_on(out: Out, router: &RouterCtx, step: Close) -> Outcome {
    let state = read_last_change(router).await?.fail_safe;
    let countdown = state
        .and_then(|fail_safe| fail_safe.seconds_left())
        .filter(|&seconds| seconds > 0 && step != Close::Rollback);
    match countdown {
        Some(seconds) => out.note(&out.tr(
            keys::CLI_FAILSAFE_COUNTDOWN_RUNNING,
            &[("seconds", &seconds.to_string())],
        )),
        None => stays_on(out),
    }
    Ok(())
}

/// Ends by `step` a run that another process left; `left` is that run when its record says
/// it left the timer it armed running.
///
/// Only that timer is turned off. Nothing stays connected after a rollback's restart, so
/// the mode is then turned off (and read back) first and the router is rebooted into its
/// saved configuration. A timer the run did not arm is never touched: its countdown, or
/// the mode, is named with the command that turns it off.
///
/// # Errors
///
/// As [`reported`]; a restart that fails after the disarm says the timer is now off.
// NOT cancel-safe: a disarm, save or reboot sent to the router may finish without its report.
pub(crate) async fn end_left_run(
    out: Out,
    changes: &mut ChangeSet,
    router: &RouterCtx,
    left: Option<&Run<'_>>,
    (step, permission): (Close, Permission),
) -> Result<Closed, Failure> {
    let timer = match left {
        Some(_) => Some(SafetyMode::for_change(changes)?),
        None => None,
    };
    if timer.is_none() && fail_safe::armed(&changes.baseline().fail_safe) == Some(true) {
        say_left_on(out, router, step).await?;
    }
    if let (Close::Rollback, Some(mode @ SafetyMode::Router)) = (step, timer) {
        let off = (Close::KeepUnsaved, permission);
        // A refused disarm leaves the router as it was: nothing is rolled back.
        let _: Closed = close(changes, router, Some(mode), off)
            .await
            .map_err(|refused| {
                let exit = Failure::from(refused.into_source()).exit();
                Failure::armed(exit, ArmedFate::Unknown)
            })?;
        if let Some(run) = left {
            run.timer_left(false);
        }
        return reported(
            out,
            step,
            close(changes, router, None, (step, permission)).await,
        )
        .map_err(|failure| failure.headlined(keys::CLI_ROLLBACK_TIMER_OFF_NOT_RESTARTED));
    }
    let closed = reported(
        out,
        step,
        close(changes, router, timer, (step, permission)).await,
    )?;
    if let Some(run) = left {
        run.timer_left(false);
    }
    Ok(closed)
}
