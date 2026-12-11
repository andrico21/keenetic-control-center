//! Undoing a line addition that failed: the removal runs only for a line that still holds what
//! the addition set.

use kcc_app::workflow::{ChangeSet, WorkflowError};

use super::{Failed, LineAddError};
use crate::{
    RouterCtx,
    nvox::{configured, scope::Scope},
    workflow_error::raised_before_the_send,
};

/// Removes the line of a failed addition, when it still holds what the addition set, and says what
/// is left.
///
/// The router's state is taken first: the removal's own conflict check then refuses any change
/// made after it. The lines are read second, so the read sees every change made before the state
/// was taken. No line of that id listed: nothing of the addition is there. One that holds another
/// name, account, domain, proxy or transport than the addition set is not the addition's, or was
/// changed after it was built: it is left alone. A router that cannot be read leaves the question
/// open, and nothing is removed.
///
/// What nobody can close is the round trip of the removal itself: RCI has no conditional delete,
/// so a change that lands while `no nvox sip` is on its way is removed with the line.
// NOT cancel-safe: dropped before the removal is sent, the router keeps the line.
pub(super) async fn run(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    failed: Failed<'_>,
) -> LineAddError {
    let Failed {
        spec,
        removal,
        enabling,
        source: failure,
    } = failed;
    // Only the enabling can have switched the line on, and only when it was sent.
    let may_be_enabled = enabling && !raised_before_the_send(&failure);
    let source = Box::new(failure);
    // The failed change moved the state the conflict check compares: the removal would be refused
    // as a foreign change. Taking the state before the ownership is read makes the proof the one
    // the removal's own check holds.
    let observed = match changes.adopt_current_state().await {
        Ok(()) => configured::read(router).await.ok(),
        Err(_unread) => None,
    };
    let Some(held) = observed else {
        return LineAddError::Unread {
            source,
            may_be_enabled,
        };
    };
    let Some(listed) = held.item(Scope::Sip, &spec.id) else {
        return LineAddError::NotCreated { source };
    };
    if !spec.describes(listed) {
        return LineAddError::NotOurs {
            source,
            may_be_enabled,
        };
    }
    match changes.apply_cli(removal).await {
        Ok(_removed) => LineAddError::Removed { source },
        Err(refused) => {
            // The removal's read-back also holds the lines beside the line: one dropped by somebody
            // else fails it though the line itself is gone, and "could not be removed" would
            // send the user to remove what no longer exists.
            if matches!(refused, WorkflowError::VerificationFailed { field: _ })
                && configured::read(router)
                    .await
                    .is_ok_and(|now| now.item(Scope::Sip, &spec.id).is_none())
            {
                return LineAddError::Removed { source };
            }
            LineAddError::NotRemoved {
                source,
                removal: Box::new(refused),
                may_be_enabled,
            }
        }
    }
}
