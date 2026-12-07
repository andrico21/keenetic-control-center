//! Adding an IPv6 subnet as two changes, and undoing it when either fails.
//!
//! The router runs every line of a batch whatever an earlier line did, so a subnet sent as one
//! batch can end bound to its segment with half of its members. The lines that build the
//! subnet therefore go as one change, read back, and only a built subnet is bound, as a second
//! change. A change that fails at any point is followed by the removal of the subnet, unless
//! the subnet was there before the call: that one was not made by it, and it is never removed.

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeResult, WorkflowError},
};
use kcc_rci::ObjectName;

use super::{error::OptionError, model::Ipv6Subnet, plan, read};
use crate::{RouterCtx, interfaces::membership};

/// Whether the router has a subnet named `name`.
///
/// Its `show rc` lists it, or its running configuration has a line of it. Either says so,
/// because a subnet that is only half there must not be taken for one that is not.
///
/// # Errors
///
/// Returns the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn lists(router: &RouterCtx, name: &ObjectName) -> crate::Result<bool> {
    let listed = read::options(router)
        .await?
        .ipv6_subnets
        .iter()
        .any(|row| row.name == name.as_str());
    if listed {
        return Ok(true);
    }
    Ok(membership::configuration_lines(router)
        .await?
        .iter()
        .any(|line| {
            matches!(line.as_slice(), [first, second, subnet, ..]
                if first == "ipv6" && second == "subnet" && subnet == name.as_str())
        }))
}

/// Says what is left after `failure` stopped the addition of the subnet `name`, removing it
/// first when this call created it.
///
/// The router is read first: when it lists no such subnet nothing was created and nothing is
/// removed. A router that cannot be read may hold the subnet, so the removal is tried.
// NOT cancel-safe: dropped before the removal is sent, the router keeps the subnet.
async fn undo(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    (name, existed): (&ObjectName, bool),
    failure: WorkflowError,
) -> OptionError {
    let name_text = name.as_str().to_owned();
    let source = Box::new(failure);
    if existed {
        return OptionError::Existing {
            name: name_text,
            source,
        };
    }
    if !lists(router, name).await.unwrap_or(true) {
        return OptionError::NotCreated {
            name: name_text,
            source,
        };
    }
    let removal =
        match plan::subnet_removal(router, name).and_then(|operation| plan::request(&operation)) {
            Ok(request) => request,
            Err(refused) => {
                return OptionError::NotRemoved {
                    name: name_text,
                    source,
                    removal: Box::new(refused.into()),
                };
            }
        };
    // The failed change moved the state the conflict check compares: the removal would be
    // refused as a foreign change.
    let removed = match changes.adopt_current_state().await {
        Ok(()) => changes.apply_cli(removal).await,
        Err(unread) => Err(unread),
    };
    match removed {
        Ok(_removed) => OptionError::Removed {
            name: name_text,
            source,
        },
        Err(failed) => OptionError::NotRemoved {
            name: name_text,
            source,
            removal: Box::new(failed),
        },
    }
}

/// Adds the IPv6 subnet `subnet`, or changes the one of that name.
///
/// # Errors
///
/// Returns [`OptionError::Domain`] for a refusal before anything is sent
/// ([`plan::subnet_changes`]), [`OptionError::Workflow`] when the preflight refuses, and else
/// an [`OptionError::NotCreated`], [`OptionError::Existing`], [`OptionError::Removed`] or
/// [`OptionError::NotRemoved`] saying what is left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
pub(super) async fn apply(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    subnet: &Ipv6Subnet,
) -> CoreResult<CliChangeResult, OptionError> {
    let (building, binding) = plan::subnet_changes(router, subnet).await?;
    let (build, bind) = (plan::request(&building)?, plan::request(&binding)?);
    let existed = lists(router, &subnet.name).await?;
    // Nothing is sent yet: a refusal here is no subnet of ours.
    changes.prepare(Permission::Write).await?;
    let bound = match changes.apply_cli(build).await {
        Ok(_built) => changes.apply_cli(bind).await,
        Err(source) => Err(source),
    };
    match bound {
        Ok(result) => Ok(result),
        Err(source) => Err(undo(changes, router, (&subnet.name, existed), source).await),
    }
}
