//! The shared safety bracket: arm a router's recovery timer, do the work, disarm, report.
//!
//! [`guarded`] is the one bracket every surface runs a management change through. It keeps
//! these invariants:
//!
//! - **Nothing is armed for a refused bracket.** A dead audit writer and a request the
//!   caller can no longer hold (`hold` returns false, [`WorkflowError::Unowned`]) are
//!   refused before anything is sent to the router. The arm's write preflight
//!   ([`ChangeSet::prepare`]: permission, conflict check, backup) runs before the arm, so
//!   its refusal sends no change and reads as nothing armed.
//! - **The router's fail-safe setting is left as it was.** When the change set's baseline
//!   shows the mode already on (enabled by the owner, an operator or another run), the
//!   bracket is refused with [`WorkflowError::RecoveryTimerInUse`] before anything is sent.
//!   When only the arm's answer shows it ([`super::was_already_on`]), the bracket stops
//!   there: it sends no change and no disarm, and reports the countdown its arm started
//!   ([`ArmedFate::CountdownStarted`]): no documented command stops it without saving the
//!   running configuration or turning the mode off, so the operator decides. A mode the
//!   bracket turned on is turned off and read back.
//! - **Every arm has an owner.** Once the arm is sent, the bracket returns only after a
//!   disarm was sent: after a failed arm, and after the work, whatever the work returned.
//!   A failure whose disarm was refused reports the timer as armed. Only a dropped future
//!   or a panicking work escapes this; then the router's own timer restores its saved
//!   configuration, as it is meant to when kcc loses the router. Callers keep the future
//!   alive (the Web holds its request first). The disarm skips the write preflight
//!   ([`ChangeSet::apply_recovery`]): a conflict or a failed backup never keeps it from
//!   being sent.
//! - **The count balances.** The bracket enters the process-wide count
//!   ([`kcc_app::brackets::Brackets`]) right before the arm and leaves it when it ends,
//!   on every return path, on unwind and when dropped, so that a server waits for every
//!   open bracket before it exits and never for a closed one.
//! - **A failure never reads as armed when the timer is off, nor as off when it may be
//!   armed.** [`recovery::Failure::fate`] is `None` only when no arm was sent or a disarm
//!   was accepted after it; [`ArmedFate::NotSent`] when the arm failed after its preflight
//!   and so did its disarm; [`ArmedFate::Applied`] when the work reported an applied change;
//!   [`ArmedFate::Unknown`] otherwise.
//! - **One permission authorizes the whole bracket.** Arm, work and disarm are all
//!   authorized by the permission of the change the timer protects, so a role that may
//!   make the change may also close its bracket.
//! - **No receipt holds back the disarm.** Inside the bracket the change set defers its
//!   audit receipts ([`ChangeSet::defer_audit`]): arm, work and disarm are queued for the
//!   audit writer in the order they were sent and return at once, so another process
//!   holding the audit append lock cannot delay the disarm. After the disarm the bracket
//!   waits at most [`BRACKET_AUDIT_WAIT`] for its receipts; entries still queued then are
//!   reported as pending and written later, in order. A writer that failed meanwhile is
//!   the bracket's failure, after a failed arm too (the timer's fate is still decided by
//!   the disarm), and a writer already dead when the work would start refuses the work.

use kcc_app::{
    audit::receipt::BRACKET_AUDIT_WAIT,
    permissions::Permission,
    workflow::{ChangeSet, WorkflowError, fail_safe},
};
use kcc_i18n::{bundle::MessageKey, keys};

use super::{
    MANAGEMENT_SECONDS, SafetyMode, SafetyNet,
    recovery::{self, Failure},
    was_already_on,
};
use crate::RouterCtx;

/// What a failed bracket left on the router: every variant means the recovery timer may
/// still be armed and restore the saved configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ArmedFate {
    /// The arm failed after its preflight passed, and so did its disarm: nothing else was
    /// sent.
    NotSent,
    /// The change was applied but the disarm failed.
    Applied,
    /// The change may or may not have been applied, and the disarm failed.
    Unknown,
    /// The configuration was saved but the disarm failed.
    Saved,
    /// Only the arm's answer revealed that the mode was already on: nothing else was sent
    /// and nothing was disarmed, so the countdown that arm started is running.
    CountdownStarted,
}

impl ArmedFate {
    /// The message that tells the user what happened and that the timer may be armed.
    #[inline]
    #[must_use]
    pub const fn message_key(self) -> MessageKey {
        match self {
            Self::NotSent => keys::MANAGEMENT_NOT_SENT_ARMED,
            Self::Applied => keys::MANAGEMENT_DISARM_FAILED,
            Self::Unknown => keys::MANAGEMENT_OUTCOME_UNKNOWN_ARMED,
            Self::Saved => keys::FINISH_SAVED_ARMED,
            Self::CountdownStarted => keys::MANAGEMENT_COUNTDOWN_STARTED,
        }
    }
}

/// Runs `work` inside the router's recovery timer of `mode`, all of it authorized by
/// `permission`, the permission of the change the timer protects.
///
/// `hold` is asked right before the arm whether the caller still owns the request (the Web
/// holds its request; other surfaces pass `|| true`). `work` returns its value and whether
/// at least one change item applied.
///
/// # Errors
///
/// A failure whose [`Failure::fate`] says whether the timer may still be armed: refused
/// before the arm (dead audit writer, a recovery timer somebody else armed, request no
/// longer held, the arm's write preflight) with no change sent; the arm's error, or the
/// audit writer's failure after it; or the work's error, the disarm's error after
/// successful work, or the audit writer's failure before it wrote the bracket's receipts.
// NOT cancel-safe: dropped after the arm is sent, the recovery timer stays armed with nobody
// to disarm or report it; callers keep the future alive until it returns.
#[inline]
pub async fn guarded<T, E, H, W>(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    mode: SafetyMode,
    permission: Permission,
    hold: H,
    work: W,
) -> Result<T, Failure<E>>
where
    E: From<WorkflowError>,
    H: FnOnce() -> bool,
    W: AsyncFnOnce(&mut ChangeSet, &RouterCtx) -> Result<(T, bool), E>,
{
    let refused = |error: WorkflowError| recovery::refused(E::from(error));
    changes.audit_alive().map_err(refused)?;
    if fail_safe::armed(&changes.baseline().fail_safe) == Some(true) {
        return Err(recovery::timer_in_use(E::from(
            WorkflowError::RecoveryTimerInUse,
        )));
    }
    if !hold() {
        return Err(refused(WorkflowError::Unowned));
    }
    changes.prepare(permission).await.map_err(refused)?;
    let _open = changes.enter_bracket();
    changes.defer_audit();
    let armed = SafetyNet::arm(changes, router, mode, MANAGEMENT_SECONDS, permission).await;
    if armed.as_ref().is_ok_and(was_already_on) {
        // The mode belongs to whoever turned it on: nothing is sent and it is left on.
        let source = match changes.settle_audit(BRACKET_AUDIT_WAIT).await {
            Ok(()) => WorkflowError::RecoveryTimerInUse,
            Err(audit) => audit,
        };
        return Err(recovery::countdown_started(E::from(source)));
    }
    if let Err(error) = armed {
        let disarm = SafetyNet::disarm(changes, router, mode, permission).await;
        let source = match changes.settle_audit(BRACKET_AUDIT_WAIT).await {
            Ok(()) => error,
            Err(audit) => audit,
        };
        return Err(recovery::arm_failed(
            E::from(source),
            disarm.map_err(E::from),
        ));
    }
    let worked = match changes.audit_alive() {
        Ok(()) => work(changes, router).await,
        Err(error) => Err(E::from(error)),
    };
    let disarm = SafetyNet::disarm(changes, router, mode, permission)
        .await
        .map_err(E::from);
    let applied = worked.as_ref().is_ok_and(|&(_, applied)| applied);
    let settled = changes.settle_audit(BRACKET_AUDIT_WAIT).await;
    let completed = match settled {
        Ok(()) => worked.map(|(value, _)| value),
        Err(error) => worked.and(Err(E::from(error))),
    };
    recovery::finish_applied(completed, disarm, applied)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test assertions are not rendered API documentation"
)]
mod tests {
    use kcc_app::permissions::Permission;
    use kcc_catalog::Risk;
    use kcc_i18n::keys;

    use super::{ArmedFate, SafetyNet};

    /// A management change needs only its own permission; a destructive one adds
    /// `Destructive` once, and a diagnostic always adds `Read`.
    #[test]
    fn required_adds_destructive_only_for_destructive_risk() {
        use Permission::{Destructive, Diagnostics, RawRci, Read, Write};
        for (permission, risk, expected) in [
            (Write, Risk::Management, vec![Write]),
            (RawRci, Risk::Management, vec![RawRci]),
            (Write, Risk::Destructive, vec![Write, Destructive]),
            (Destructive, Risk::Destructive, vec![Destructive]),
            (Diagnostics, Risk::Management, vec![Diagnostics, Read]),
            (
                Diagnostics,
                Risk::Destructive,
                vec![Diagnostics, Read, Destructive],
            ),
        ] {
            assert_eq!(SafetyNet::required(permission, risk), expected);
        }
    }

    /// Every armed fate names a message that says the timer may still be armed.
    #[test]
    fn armed_fates_name_their_messages() {
        for (fate, key) in [
            (ArmedFate::NotSent, keys::MANAGEMENT_NOT_SENT_ARMED),
            (ArmedFate::Applied, keys::MANAGEMENT_DISARM_FAILED),
            (ArmedFate::Unknown, keys::MANAGEMENT_OUTCOME_UNKNOWN_ARMED),
            (ArmedFate::Saved, keys::FINISH_SAVED_ARMED),
            (
                ArmedFate::CountdownStarted,
                keys::MANAGEMENT_COUNTDOWN_STARTED,
            ),
        ] {
            assert_eq!(fate.message_key(), key);
        }
    }
}
