//! Undoing a Wi-Fi network addition that failed: the removal runs only for a network the
//! addition made.

use kcc_app::workflow::{ChangeSet, CliChangeRequest, WorkflowError};

use super::NetworkAddError;
use crate::{
    RouterCtx,
    wifi::{network_add_plan::NetworkAddPlan, network_spec::NetworkSpec, networks::read},
};

/// A change of an addition that failed, with what the compensation needs.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the failure is private to the Wi-Fi addition; its executor beside it builds it"
)]
pub(super) struct Failed<'plan> {
    /// The plan of the addition.
    pub(super) plan: &'plan NetworkAddPlan,
    /// The network the addition was asked to make.
    pub(super) spec: &'plan NetworkSpec,
    /// The removal of the network.
    pub(super) removal: CliChangeRequest,
    /// Whether the failed change was the enabling.
    pub(super) enabling: bool,
    /// Why the change failed.
    pub(super) source: WorkflowError,
}

/// Whether `error` can only have been raised before the change sent its first line.
///
/// The change workflow refuses a change before it sends anything for a command that cannot be
/// built, a role that lacks the permission, a router that changed since the change set last
/// looked (the conflict check) and a backup that failed. Any other error may follow a
/// partially applied batch: a line the router refused after others it ran, a read-back that
/// does not show the lines, a dropped connection, an audit entry that was not written. The
/// error that says "partially applied" is the refused line's own, so it cannot be told from
/// one raised before the send: such an error is not in this list.
pub(super) const fn raised_before_the_send(error: &WorkflowError) -> bool {
    matches!(
        error,
        WorkflowError::SecretCommand(_)
            | WorkflowError::PermissionDenied { router: _ }
            | WorkflowError::Conflict { agent: _ }
            | WorkflowError::Backup(_)
    )
}

/// Removes the network of a failed addition, when the addition made it, and says what is left.
///
/// The router is read first. No network of that id listed: nothing of the addition is there.
/// One that holds another name, segment or security than the addition set is not the
/// addition's, or was changed after it was built: it is left alone. A router that cannot be
/// read leaves the question open, and nothing is removed.
// NOT cancel-safe: dropped before the removal is sent, the router keeps the network.
pub(super) async fn run(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    failed: Failed<'_>,
) -> NetworkAddError {
    let Failed {
        plan,
        spec,
        removal,
        enabling,
        source: failure,
    } = failed;
    // Only the enabling can have turned the network on, and only when it was sent.
    let may_be_enabled = enabling && !raised_before_the_send(&failure);
    let source = Box::new(failure);
    let Ok(networks) = read(router).await else {
        return NetworkAddError::Unread {
            source,
            may_be_enabled,
        };
    };
    let Some(network) = networks
        .iter()
        .find(|network| network.id == plan.id.as_str())
    else {
        return NetworkAddError::NotCreated { source };
    };
    if !spec.describes(network) {
        return NetworkAddError::NotOurs { source };
    }
    // The failed change moved the state the conflict check compares: the removal would
    // be refused as a foreign change.
    let removed = match changes.adopt_current_state().await {
        Ok(()) => changes.apply_cli(removal).await,
        Err(unread) => Err(unread),
    };
    match removed {
        Ok(_removed) => NetworkAddError::Removed { source },
        Err(refused) => NetworkAddError::NotRemoved {
            source,
            removal: Box::new(refused),
            may_be_enabled,
        },
    }
}
