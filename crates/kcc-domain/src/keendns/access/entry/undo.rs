//! Undoing an entry addition that failed: the removal runs only for an entry that holds no more
//! than the addition set.

use kcc_app::workflow::{ChangeSet, WorkflowError};

use super::{
    EntrySpec, Held,
    apply::{EntryAddError, Failed},
};
use crate::{RouterCtx, keendns::access::read, workflow_error::raised_before_the_send};

/// Removes the entry of a failed addition, when it holds no more than the addition set, and
/// says what is left.
///
/// The router's state is taken first: the removal's own conflict check then refuses any change
/// made after it. The entries are read second, so the read sees every change made before the
/// state was taken. No entry of that name listed: nothing of the addition is there. One that
/// holds another upstream, option or exposure than the addition set is not the addition's, or
/// was changed after it was built: it is left alone. A router that cannot be read leaves the
/// question open, and nothing is removed.
///
/// What nobody can close is the round trip of the removal itself: RCI has no conditional
/// delete, so a change that lands while `no ip http proxy` is on its way is removed with the
/// entry.
// NOT cancel-safe: dropped before the removal is sent, the router keeps the entry.
pub(super) async fn run(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    failed: Failed<'_>,
) -> EntryAddError {
    let Failed {
        spec,
        removal,
        held,
        source: failure,
    } = failed;
    // Only the publishing can have opened the entry, and only when it was sent.
    let may_be_public =
        held == (Held::Built { publishing: true }) && !raised_before_the_send(&failure);
    let source = Box::new(failure);
    // The failed change moved the state the conflict check compares: the removal would be
    // refused as a foreign change. Taking the state before the ownership is read makes the
    // proof the one the removal's own check holds.
    let observed = match changes.adopt_current_state().await {
        Ok(()) => read::entries(router).await.ok(),
        Err(_unread) => None,
    };
    let Some(entries) = observed else {
        return EntryAddError::Unread {
            source,
            may_be_public,
        };
    };
    let Some(listed) = entries.iter().find(|listed| listed.entry.name == spec.name) else {
        return EntryAddError::NotCreated { source };
    };
    if !spec.describes(listed, held) {
        return EntryAddError::NotOurs {
            source,
            may_be_public,
        };
    }
    match changes.apply_cli(removal).await {
        Ok(_removed) => EntryAddError::Removed { source },
        Err(refused) => EntryAddError::NotRemoved {
            source,
            removal: Box::new(refused),
            may_be_public,
        },
    }
}

/// Stops an addition whose entry no longer is what its build made, right before the publishing
/// would be sent.
///
/// # Errors
///
/// The failure that stops the addition: a conflict when the entry was changed or deleted, or the
/// read's own error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn still_built(
    changes: &ChangeSet,
    router: &RouterCtx,
    spec: &EntrySpec,
) -> Result<(), WorkflowError> {
    let entries = read::entries(router).await.map_err(WorkflowError::from)?;
    let held = Held::Built { publishing: false };
    if entries
        .iter()
        .any(|listed| listed.entry.name == spec.name && spec.describes(listed, held))
    {
        return Ok(());
    }
    match changes.current_last_change().await {
        Ok(last) => Err(WorkflowError::Conflict { agent: last.agent }),
        Err(unread) => Err(unread),
    }
}
