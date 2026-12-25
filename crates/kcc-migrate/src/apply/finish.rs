//! Explicit persistence, rollback, and timer-loss recovery.
//!
//! A run arms a recovery timer only when the operator asked for it. Under that timer every
//! failure of a finish before its closing step is sent (a change made after verification, a
//! lost router detection) leaves the timer armed, so it is [`ApplyError::FinishFailed`],
//! which every surface reports as still armed. Without one, commit saves, keep-unsaved
//! sends nothing and a rollback reboots the router, only when the operator chooses it.

use alloc::sync::Arc;
use core::time::Duration;

use kcc_app::permissions::Permission;
use kcc_catalog::Catalog;
use kcc_domain::{
    RouterCtx,
    configuration::{
        SafetyMode, SafetyNet,
        bracket::ArmedFate,
        close::{Close, Closed, close},
    },
};
use kcc_rci::ConfigKind;
use secrecy::ExposeSecret as _;
use tokio::time::timeout;

use super::{Applier, ApplyError};
use crate::{refusal::PathKind, source::SourceConfig};

/// Commits only a successfully verified, unfinished apply.
///
/// # Errors
/// Returns invalid lifecycle failures, [`ApplyError::SavedDisarmFailed`] when the
/// configuration was saved but the timer could not be disarmed, and
/// [`ApplyError::FinishFailed`] (still armed) for every other failure.
// NOT cancel-safe: commit can persist before the caller receives its result.
pub(super) async fn commit(applier: &mut Applier) -> Result<(), ApplyError> {
    if !applier.report.verified || applier.report.finished {
        return Err(ApplyError::Verification);
    }
    let ctx = armed_context(applier).await?;
    let save = (Close::Save, Permission::Migrate);
    let timed = applier.timer.is_some();
    let _: Closed = close(&mut applier.changes, &ctx, applier.timer, save)
        .await
        .map_err(|error| match error.fate() {
            Some(ArmedFate::Saved) => ApplyError::SavedDisarmFailed,
            Some(_) => ApplyError::FinishFailed,
            None if timed => ApplyError::FinishFailed,
            None => ApplyError::CommittedSaveFailed,
        })?;
    applier.report.finished = true;
    Ok(())
}

/// Disarms recovery for a verified, unfinished apply and persists nothing.
///
/// # Errors
/// Returns invalid lifecycle failures, [`ApplyError::FinishFailed`] (still armed) when it
/// fails before the disarm is sent, or [`ApplyError::DisarmFailed`].
// NOT cancel-safe: the disarm can reach the router before the caller receives its result.
pub(super) async fn keep_unsaved(applier: &mut Applier) -> Result<(), ApplyError> {
    if !applier.report.verified || applier.report.finished {
        return Err(ApplyError::Verification);
    }
    if applier.timer.is_none() {
        applier.report.finished = true;
        return Ok(());
    }
    let ctx = armed_context(applier).await?;
    let keep = (Close::KeepUnsaved, Permission::Migrate);
    let _: Closed = close(&mut applier.changes, &ctx, applier.timer, keep)
        .await
        .map_err(|_error| ApplyError::DisarmFailed)?;
    applier.report.finished = true;
    Ok(())
}

/// Requests explicit router rollback, then checks original startup identity.
///
/// Rolling back a verified run is the user's choice and needs
/// [`SafetyNet::CONTROL_PERMISSION`]; rolling back a failed run is the run's own recovery
/// and is sent under its `Migrate`.
///
/// A failed run that already ended (the router or kcc restored the saved configuration
/// and kcc proved it) has nothing left to roll back: it succeeds and sends nothing.
///
/// # Errors
/// Returns [`ApplyError::Validation`] for a finished successful run,
/// [`ApplyError::FinishFailed`] (still armed) when the rollback could not be sent or
/// confirmed, or reconnect and identity mismatch errors after it.
// NOT cancel-safe: rollback may reboot before its response is received.
pub(super) async fn rollback(applier: &mut Applier) -> Result<(), ApplyError> {
    if applier.report.finished {
        return match applier.report.failure {
            Some(_) => Ok(()),
            None => Err(ApplyError::Validation),
        };
    }
    let permission = if applier.report.failure.is_some() {
        Permission::Migrate
    } else {
        SafetyNet::CONTROL_PERMISSION
    };
    let failed = unfinished(applier);
    let ctx = context(applier).await.map_err(|_error| failed)?;
    let closed = close(
        &mut applier.changes,
        &ctx,
        applier.timer,
        (Close::Rollback, permission),
    )
    .await
    .map_err(|_error| failed)?;
    if wait_restored(applier).await.is_err() {
        return Err(if closed.restarting {
            ApplyError::RollbackRestarting
        } else {
            failed
        });
    }
    release(applier).await?;
    applier.report.finished = true;
    Ok(())
}

/// The failure of a finish that did not complete: still armed under a timer.
const fn unfinished(applier: &Applier) -> ApplyError {
    if applier.timer.is_some() {
        ApplyError::FinishFailed
    } else {
        ApplyError::Workflow
    }
}

/// Proves that nothing changed the router since verification and returns the context of
/// the applier's current connection.
///
/// # Errors
/// [`ApplyError::FinishFailed`]: a change since verification or a lost detection leaves
/// the recovery timer armed.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, two reads.
async fn armed_context(applier: &Applier) -> Result<RouterCtx, ApplyError> {
    let failed = unfinished(applier);
    applier
        .changes
        .ensure_unchanged()
        .await
        .map_err(|_error| failed)?;
    context(applier).await.map_err(|_error| failed)
}

/// The router context of the applier's current connection.
///
/// # Errors
/// Returns unreachability or an unsupported firmware catalog.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single detection read.
async fn context(applier: &Applier) -> Result<RouterCtx, ApplyError> {
    let client = applier.changes.client();
    let catalog = Catalog::for_router(
        &client
            .detect()
            .await
            .map_err(|_error| ApplyError::Unreachable)?,
    )
    .map_err(|_error| ApplyError::Validation)?;
    Ok(RouterCtx::new(Arc::clone(&client), catalog))
}

/// Waits out the armed timer and proves the original configuration returned.
///
/// # Errors
/// Returns the typed router rollback outcome or an unproven recovery failure.
// NOT cancel-safe: it awaits `wait_restored`, which may already have switched the change set
// back to the original connection when dropped, and dropped before the end it leaves
// `report.finished` unset although the router may have rolled back.
pub(super) async fn recover(applier: &mut Applier) -> Result<(), ApplyError> {
    if applier.timer.is_none() {
        // Nothing restores the router by itself: the lines stay as they are, unsaved.
        return Err(ApplyError::Unreachable);
    }
    let elapsed = applier.options.clock.now().saturating_sub(applier.armed_at);
    let remaining = Duration::from_secs(applier.options.safety_seconds.saturating_add(1))
        .saturating_sub(elapsed);
    applier.options.clock.wait(remaining).await;
    wait_restored(applier).await?;
    release(applier).await?;
    applier.report.finished = true;
    Err(ApplyError::RolledBackByRouter)
}

/// Turns off the fail-safe mode the run turned on, which the router keeps across the
/// rollback reboot. A scheduled reboot is gone with the restart.
///
/// # Errors
/// [`ApplyError::FinishFailed`] (still armed) when the disarm was not read back.
// NOT cancel-safe: the disarm can reach the router before the caller receives its result.
async fn release(applier: &mut Applier) -> Result<(), ApplyError> {
    let Some(mode @ SafetyMode::Router) = applier.timer else {
        return Ok(());
    };
    let ctx = context(applier)
        .await
        .map_err(|_error| ApplyError::FinishFailed)?;
    SafetyNet::disarm(&mut applier.changes, &ctx, mode, Permission::Migrate)
        .await
        .map(drop)
        .map_err(|_error| ApplyError::FinishFailed)
}

/// Waits for original credentials and startup state after an explicit or timed rollback.
///
/// # Errors
/// Returns unreachability after the bounded recovery window.
// NOT cancel-safe: the local credential is restored after a successful router probe.
async fn wait_restored(applier: &mut Applier) -> Result<(), ApplyError> {
    timeout(Duration::from_secs(120), async {
        for _attempt in 0..120_u16 {
            if applier
                .changes
                .restore_connection(Arc::clone(&applier.original))
                .await
                .is_ok()
                && original_restored(applier).await.is_ok()
            {
                return Ok(());
            }
            applier.options.clock.wait(Duration::from_secs(1)).await;
        }
        Err(ApplyError::Unreachable)
    })
    .await
    .map_err(|_elapsed| ApplyError::Unreachable)?
}

/// Verifies both running and startup match the saved pre-change startup body.
///
/// # Errors
/// Returns unreachability or mismatched rollback identity.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only downloads configuration.
async fn original_restored(applier: &Applier) -> Result<(), ApplyError> {
    let before = SourceConfig::read(applier.backup.expose_secret(), PathKind::Router, None)
        .map_err(|_error| ApplyError::Verification)?;
    for kind in [ConfigKind::Startup, ConfigKind::Running] {
        let bytes = applier
            .changes
            .client()
            .download_config(kind)
            .await
            .map_err(|_error| ApplyError::Unreachable)?;
        let after = SourceConfig::read(bytes.expose_secret(), PathKind::Router, None)
            .map_err(|_error| ApplyError::Verification)?;
        if before.header.md5 != after.header.md5 {
            return Err(ApplyError::Verification);
        }
    }
    Ok(())
}
