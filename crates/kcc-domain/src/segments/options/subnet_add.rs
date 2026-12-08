//! Adding an IPv6 subnet as two changes, and undoing it when either fails.
//!
//! The router runs every line of a batch whatever an earlier line did, so a subnet sent as one
//! batch can end bound to its segment with half of its members. The lines that build the
//! subnet therefore go as one change, read back, and only a built subnet is bound, as a second
//! change. A change that fails after it may have sent its lines is followed by the removal of
//! the subnet, but only when the subnet was not there before the call, the router lists it
//! still holding what the addition set, and nothing changed on the router after the
//! compensation took its state; a subnet that holds another value, or was there before, is left
//! alone ([`undo`]).
//!
//! Two windows stay open, because RCI has no create-if-absent and no conditional delete: a
//! subnet somebody else creates under the name between the build's own conflict check and the
//! router running the build is overwritten by it, and when a line of the addition is then
//! refused it is removed with the subnet the addition built unless it holds another value; and
//! a change that reaches the router while the removal is on its way is removed with the subnet.

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeResult},
};
use kcc_rci::ObjectName;

use self::undo::Failed;
use super::{error::OptionError, model::Ipv6Subnet, plan, read};
use crate::{RouterCtx, interfaces::membership, workflow_error::raised_before_the_send};

mod undo;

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

/// Adds the IPv6 subnet `subnet`, or changes the one of that name.
///
/// # Errors
///
/// Returns [`OptionError::Domain`] for a refusal before anything is sent
/// ([`plan::subnet_changes`]), [`OptionError::Workflow`] when the preflight refuses, and else
/// an [`OptionError::NotCreated`] (also for a build refused before it sent a line),
/// [`OptionError::Existing`], [`OptionError::Removed`], [`OptionError::NotRemoved`],
/// [`OptionError::NotOurs`] or [`OptionError::Unread`] saying what is left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
pub(super) async fn apply(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    subnet: &Ipv6Subnet,
) -> CoreResult<CliChangeResult, OptionError> {
    let (placed, building, binding) = plan::subnet_changes(router, subnet).await?;
    let (build, bind) = (plan::request(&building)?, plan::request(&binding)?);
    let existed = lists(router, &subnet.name).await?;
    // Nothing is sent yet: a refusal here is no subnet of ours.
    changes.prepare(Permission::Write).await?;
    if let Err(source) = changes.apply_cli(build).await {
        // The change prepares again before it sends: somebody else's change since the first
        // check is a conflict raised before a line went out, whatever the router holds now.
        if raised_before_the_send(&source) {
            return Err(OptionError::NotCreated {
                name: subnet.name.as_str().to_owned(),
                source: Box::new(source),
            });
        }
        let failed = Failed {
            subnet: &placed,
            existed,
            binding: false,
            source,
        };
        return Err(undo::run(changes, router, failed).await);
    }
    // The build was sent: whatever stopped the bind, the subnet is there to undo.
    match changes.apply_cli(bind).await {
        Ok(result) => Ok(result),
        Err(source) => {
            let failed = Failed {
                subnet: &placed,
                existed,
                // A bind refused before it was sent (somebody else changed the router
                // meanwhile) leaves any bind found there to somebody else.
                binding: !raised_before_the_send(&source),
                source,
            };
            Err(undo::run(changes, router, failed).await)
        }
    }
}
