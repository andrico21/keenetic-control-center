//! Undoing what a failed access change left: the first change is put back only for an entry
//! that still holds exactly what it set.

use core::result::Result as CoreResult;

use kcc_app::workflow::{ChangeSet, WorkflowError};

use super::{Wire, apply::AccessError, plan::AccessPlan, read};
use crate::{Result, RouterCtx};

/// Says what a failed change left on the entry of `plan`, putting the first change back when
/// that is safe and the entry is the change's own.
///
/// The router's state is taken first: the restoring change's own conflict check then refuses
/// any change made after it. The entry is read second, so the read sees every change made
/// before the state was taken, and compared third:
///
/// - as it was before: nothing of the change is there;
/// - as the plan makes it: the change is applied, whatever stopped it;
/// - as the first change made it: an opening is put back, and a closing is left, because the
///   entry is private and publishing it again would undo what was asked;
/// - anything else, or no such entry: somebody else changed it, and nothing is touched.
///
/// A router that cannot be read leaves the question open, and nothing is touched.
///
/// What nobody can close is the round trip of the restoring change itself: RCI has no
/// conditional write, so a change that lands while it is on its way is overwritten.
// NOT cancel-safe: dropped before the restoring change is sent, the entry keeps what the
// first change set.
pub(super) async fn run(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    plan: &AccessPlan,
    failure: WorkflowError,
) -> AccessError {
    let source = Box::new(failure);
    let observed = match changes.adopt_current_state().await {
        Ok(()) => held(router, plan).await.ok(),
        Err(_unread) => None,
    };
    let Some(now) = observed else {
        return AccessError::Unread { source };
    };
    // A change of one line has its first change's result for its target: that is "applied".
    if now != Some(plan.middle) || now == Some(plan.target) {
        return says(plan, now, source);
    }
    let Some(restore) = &plan.restore else {
        return AccessError::LeftPrivate { source };
    };
    match changes.apply_cli(restore.clone()).await {
        Ok(_restored) => AccessError::Restored { source },
        Err(refused) => AccessError::NotRestored {
            source,
            restore: Box::new(refused),
        },
    }
}

/// Stops a change whose entry no longer holds what its first change made, right before its
/// second change would be sent.
///
/// The refresh that follows a change's read-backs takes the router's state as it is, so an
/// edit made while they ran is no conflict for the second change's own check; the entry is read
/// again instead. An entry that still holds the first change's result goes on, and for any
/// other the second change is not sent: the outcome is what [`run`] would say about it, and
/// the first change is not put back, because the entry is no longer the one it was applied to.
///
/// What stays open is the round trip between this read and the router running the second
/// change, which RCI cannot close.
///
/// # Errors
///
/// The outcome that says what the entry holds, when it does not hold the first change's result.
// NOT cancel-safe: dropped before the second change is sent, the entry keeps the first change.
pub(super) async fn still_ours(
    changes: &ChangeSet,
    router: &RouterCtx,
    plan: &AccessPlan,
) -> CoreResult<(), AccessError> {
    let (now, source) = match held(router, plan).await {
        Ok(Some(now)) if now == plan.middle => return Ok(()),
        Ok(now) => (
            now,
            match changes.current_last_change().await {
                Ok(last) => WorkflowError::Conflict { agent: last.agent },
                Err(unread) => unread,
            },
        ),
        Err(unread) => {
            return Err(AccessError::Unread {
                source: Box::new(unread.into()),
            });
        }
    };
    Err(says(plan, now, Box::new(source)))
}

/// What the entry of `plan` holds on the router: none when it lists no such entry.
///
/// # Errors
///
/// As [`super::read_access`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
async fn held(router: &RouterCtx, plan: &AccessPlan) -> Result<Option<Wire>> {
    let entries = read::entries(router).await?;
    Ok(entries
        .iter()
        .find(|listed| listed.entry.name == plan.name)
        .map(|listed| listed.wire))
}

/// What a failure left, for an entry that does not hold the first change's result: the
/// entry as it was, as the plan makes it, or something else, `None` for no such entry.
fn says(plan: &AccessPlan, now: Option<Wire>, source: Box<WorkflowError>) -> AccessError {
    match now {
        Some(wire) if wire == plan.before => AccessError::Unchanged { source },
        Some(wire) if wire == plan.target => AccessError::Applied { source },
        Some(_) | None => AccessError::NotOurs { source },
    }
}
