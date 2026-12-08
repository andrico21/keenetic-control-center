//! Undoing a Wi-Fi network addition that failed: the removal runs only for a network that
//! still holds what the addition set.

use kcc_app::workflow::{ChangeSet, CliChangeRequest, WorkflowError};

use super::NetworkAddError;
use crate::{
    RouterCtx,
    wifi::{network_add_plan::NetworkAddPlan, network_spec::NetworkSpec, networks::read},
    workflow_error::raised_before_the_send,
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

/// Removes the network of a failed addition, when it still holds what the addition set, and
/// says what is left.
///
/// The router's state is taken first: the removal's own conflict check then refuses any change
/// made after it. The networks are read second, so the read sees every change made before the
/// state was taken. No network of that id listed: nothing of the addition is there. One that
/// holds another name, segment or security than the addition set is not the addition's, or was
/// changed after it was built: it is left alone. A router that cannot be read leaves the
/// question open, and nothing is removed.
///
/// What nobody can close is the round trip of the removal itself: RCI has no conditional
/// delete, so a change that lands while `no mws wlan <id>` is on its way is removed with the
/// network.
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
    // The failed change moved the state the conflict check compares: the removal would be
    // refused as a foreign change. Taking the state before the ownership is read makes the
    // proof the one the removal's own check holds; a change made after it is that check's to
    // refuse, and one made before it is the read's to see.
    let observed = match changes.adopt_current_state().await {
        Ok(()) => read(router).await.ok(),
        Err(_unread) => None,
    };
    let Some(networks) = observed else {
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
        return NetworkAddError::NotOurs {
            source,
            may_be_enabled,
        };
    }
    match changes.apply_cli(removal).await {
        Ok(_removed) => NetworkAddError::Removed { source },
        Err(refused) => NetworkAddError::NotRemoved {
            source,
            removal: Box::new(refused),
            may_be_enabled,
        },
    }
}
