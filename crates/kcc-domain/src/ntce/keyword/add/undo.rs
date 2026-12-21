//! Undoing a profile addition that failed: the removal runs only for a profile that still
//! holds what the addition set.

use kcc_app::workflow::ChangeSet;

use super::{Failed, ProfileAddError};
use crate::{
    RouterCtx,
    ntce::keyword::{configured, profile::is_assigned},
    workflow_error::raised_before_the_send,
};

/// Removes the profile of a failed addition, when it still holds what the addition set, and
/// says what is left.
///
/// The router's state is taken first: the removal's own conflict check then refuses any change
/// made after it. The profiles are read second, so the read sees every change made before the
/// state was taken. No profile of that name listed: nothing of the addition is there. One that
/// holds another description, group or schedule than the addition set, one that is switched on
/// although the addition's switching on was not sent, and one a client or a segment was
/// assigned meanwhile is not the addition's, or was changed after it was built: it is left
/// alone. A router that cannot be read leaves the question open, and nothing is removed.
///
/// What nobody can close is the round trip of the removal itself: RCI has no conditional
/// delete, so a change that lands while `no ip hotspot filter profile` is on its way is
/// removed with the profile.
// NOT cancel-safe: dropped before the removal is sent, the router keeps the profile.
pub(super) async fn run(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    failed: Failed<'_>,
) -> ProfileAddError {
    let Failed {
        spec,
        removal,
        enabling,
        source: failure,
    } = failed;
    // Only the switching on can have turned the profile on, and only when it was sent.
    let may_be_enabled = enabling && !raised_before_the_send(&failure);
    let source = Box::new(failure);
    // The failed change moved the state the conflict check compares: the removal would be
    // refused as a foreign change. Taking the state before the ownership is read makes the
    // proof the one the removal's own check holds.
    let observed = match changes.adopt_current_state().await {
        Ok(()) => configured::read(router).await.ok(),
        Err(_unread) => None,
    };
    let Some(held) = observed else {
        return ProfileAddError::Unread {
            source,
            may_be_enabled,
        };
    };
    let Some(listed) = held
        .profiles
        .iter()
        .find(|profile| profile.name == spec.name)
    else {
        return ProfileAddError::NotCreated { source };
    };
    if !spec.describes(listed, may_be_enabled) || is_assigned(&held, &listed.name) {
        return ProfileAddError::NotOurs {
            source,
            may_be_enabled,
        };
    }
    match changes.apply_cli(removal).await {
        Ok(_removed) => ProfileAddError::Removed { source },
        Err(refused) => ProfileAddError::NotRemoved {
            source,
            removal: Box::new(refused),
            may_be_enabled,
        },
    }
}
