//! Undoing what a failed access change left: the first change is put back only for an entry
//! that still holds exactly what it set.

use kcc_app::workflow::{ChangeSet, WorkflowError};

use super::{apply::AccessError, plan::AccessPlan, read};
use crate::RouterCtx;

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
        Ok(()) => read::entries(router).await.ok(),
        Err(_unread) => None,
    };
    let Some(entries) = observed else {
        return AccessError::Unread { source };
    };
    let Some(now) = entries
        .iter()
        .find(|listed| listed.entry.name == plan.name)
        .map(|listed| listed.wire)
    else {
        return AccessError::NotOurs { source };
    };
    if now == plan.before {
        return AccessError::Unchanged { source };
    }
    if now == plan.target {
        return AccessError::Applied { source };
    }
    if now != plan.middle {
        return AccessError::NotOurs { source };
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
