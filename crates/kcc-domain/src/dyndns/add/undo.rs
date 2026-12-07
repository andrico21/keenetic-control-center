//! Undoing a profile addition that failed: the removal runs only for a profile the addition
//! made.

use kcc_app::workflow::{ChangeSet, CliChangeRequest, WorkflowError};

use super::AddError;
use crate::{
    RouterCtx,
    dyndns::{create::ProfileSpec, read::profiles},
};

/// A change of an addition that failed, with what the compensation needs.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the failure is private to the profile addition; its executor beside it builds it"
)]
pub(super) struct Failed<'plan> {
    /// The profile the addition was asked to make.
    pub(super) spec: &'plan ProfileSpec,
    /// The removal of the profile.
    pub(super) removal: CliChangeRequest,
    /// Whether the failed change was the service line.
    pub(super) activating: bool,
    /// Why the change failed.
    pub(super) source: WorkflowError,
}

/// Whether `error` can only have been raised before the change sent its line.
///
/// The change workflow refuses a change before it sends anything for a command that cannot be
/// built, a role that lacks the permission, a router that changed since the change set last
/// looked (the conflict check) and a backup that failed. Any other error may follow a line
/// the router ran: a read-back that does not show it, a dropped connection, an audit entry
/// that was not written. The error of a line the router refused cannot be told from one
/// raised before the send: such an error is not in this list.
pub(super) const fn raised_before_the_send(error: &WorkflowError) -> bool {
    matches!(
        error,
        WorkflowError::SecretCommand(_)
            | WorkflowError::PermissionDenied { router: _ }
            | WorkflowError::Conflict { agent: _ }
            | WorkflowError::Backup(_)
    )
}

/// Removes the profile of a failed addition, when the addition made it, and says what is left.
///
/// The router is read first. No profile of that name listed: nothing of the addition is
/// there. One that holds another option than the addition set is not the addition's, or was
/// changed after it was built: it is left alone. A router that cannot be read leaves the
/// question open, and nothing is removed.
// NOT cancel-safe: dropped before the removal is sent, the router keeps the profile.
pub(super) async fn run(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    failed: Failed<'_>,
) -> AddError {
    let Failed {
        spec,
        removal,
        activating,
        source: failure,
    } = failed;
    // Only the service line can have set the profile going, and only when it was sent.
    let may_be_updating = activating && !raised_before_the_send(&failure);
    let source = Box::new(failure);
    let Ok(listed) = profiles(router).await else {
        return AddError::Unread {
            source,
            may_be_updating,
        };
    };
    let Some(profile) = listed
        .iter()
        .find(|profile| profile.name == spec.name.as_str())
    else {
        return AddError::NotCreated { source };
    };
    if !spec.describes(profile) {
        return AddError::NotOurs { source };
    }
    match changes.apply_cli(removal).await {
        Ok(_removed) => AddError::Removed { source },
        Err(refused) => AddError::NotRemoved {
            source,
            removal: Box::new(refused),
            may_be_updating,
        },
    }
}
