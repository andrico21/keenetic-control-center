//! Arming the run's recovery timer, and turning it off when preflight stops.

use kcc_app::{permissions::Permission, workflow::ChangeSet};
use kcc_domain::{
    RouterCtx,
    configuration::{SafetyMode, SafetyNet, was_already_on},
};

use super::ApplyError;

/// Arms recovery for `seconds` under the run's `Migrate`; an arm whose result was lost
/// is disarmed, and a mode that was already on is left on.
///
/// # Errors
/// [`ApplyError::CountdownStarted`] when the router answered that its mode was already on
/// (the arm started a countdown kcc does not own, and nothing disarms it),
/// [`ApplyError::Workflow`] when the disarm after a lost arm succeeded, otherwise
/// [`ApplyError::ArmUnconfirmed`].
// NOT cancel-safe: the arm or the disarm can reach the router before the caller receives
// its result.
pub(super) async fn arm(
    changes: &mut ChangeSet,
    ctx: &RouterCtx,
    mode: SafetyMode,
    seconds: u64,
) -> Result<(), ApplyError> {
    match SafetyNet::arm(changes, ctx, mode, seconds, Permission::Migrate).await {
        Ok(armed) if was_already_on(&armed) => Err(ApplyError::CountdownStarted),
        Ok(_armed) => Ok(()),
        // The arm may still have reached the router.
        Err(_lost) => Err(match disarm(changes, ctx, mode).await {
            Ok(()) => ApplyError::Workflow,
            Err(()) => ApplyError::ArmUnconfirmed,
        }),
    }
}

/// Turns off the recovery this run armed, also after a reboot: the router keeps its
/// fail-safe mode across one.
///
/// The original error is kept only when the disarm was read back; otherwise the result is
/// [`ApplyError::FinishFailed`], which reports recovery as still armed.
// NOT cancel-safe: the disarm can reach the router before the caller receives its result.
pub(super) async fn settle(
    error: ApplyError,
    changes: &mut ChangeSet,
    ctx: &RouterCtx,
    mode: SafetyMode,
) -> ApplyError {
    match disarm(changes, ctx, mode).await {
        Ok(()) => error,
        Err(()) => ApplyError::FinishFailed,
    }
}

/// Disarms under the run's `Migrate`.
///
/// # Errors
/// A disarm that was not read back; the workflow logs why.
// NOT cancel-safe: the disarm can reach the router before the caller receives its result.
async fn disarm(changes: &mut ChangeSet, ctx: &RouterCtx, mode: SafetyMode) -> Result<(), ()> {
    SafetyNet::disarm(changes, ctx, mode, Permission::Migrate)
        .await
        .map(drop)
        .map_err(drop)
}
