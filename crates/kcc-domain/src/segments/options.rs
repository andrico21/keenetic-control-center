//! The options of a segment and of the router's multicast and IPv6 services: multicast DNS
//! relay, the IGMP proxy and its IPTV roles, the PPPoE pass-through and IPv6 subnets.
//!
//! Every option is one [`model::SegmentOption`], planned and applied the same way: each line
//! is verified in the running configuration as the complete line, with the other lines of its
//! family still configured, and an IPv6 subnet or an IGMP role is also read back from its own
//! row of `show rc` by the subnet's name or the interface's id. A removal (the PPPoE
//! pass-through, an IPv6 subnet) names a row the router lists, and an option that names an
//! interface names a row the router lists, by its id or its key, and is sent under the id, or
//! nothing is sent. An IPv6 subnet is added as two changes and removed again when either
//! fails and the router still holds what the addition set ([`error::OptionError`]).

pub mod error;
pub mod model;
mod plan;
mod read;
mod rows;
mod steps;
mod subnet_add;

use core::result::Result as CoreResult;

use kcc_app::workflow::{ChangeSet, CliChangeResult};

use self::{
    error::OptionError,
    model::{Options, SegmentOption},
};
use crate::{ChangeOp, Result, RouterCtx};

/// Reads the multicast DNS relay, the IGMP proxy and its roles, the PPPoE pass-through, the
/// IPv6 subnets, the content-filter assignments of interfaces and the speed limits.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "read_options is the requested public domain API"
)]
pub async fn read_options(router: &RouterCtx) -> Result<Options> {
    read::options(router).await
}

/// Plans one option change.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when a removal names a PPPoE pass-through or an
/// IPv6 subnet the router does not list, or an option names an interface the router does not
/// list, [`crate::DomainError::ItemAmbiguous`] when it lists the
/// subnet twice, [`crate::DomainError::Validation`] when the catalog refuses a step, a prefix
/// length is outside 1 to 128 or a pass-through joins an interface to itself, and the read's
/// errors for a removal or an option that names an interface.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only reads; cancellation changes nothing on the router.
#[inline]
pub async fn plan_option(router: &RouterCtx, option: &SegmentOption) -> Result<ChangeOp> {
    plan::plan(router, option).await
}

/// Executes `option` through the protected workflow, which reads every line back before it
/// audits the change.
///
/// An IPv6 subnet is built and read back first and bound to its segment as a second change;
/// when either fails, a subnet this call created is removed again if the router still holds
/// what the call set, and the error says what is left. The option is planned again here, so
/// the lines sent are the ones of the router as it is now.
///
/// # Errors
///
/// Returns an [`OptionError`]: a refusal before anything was sent, the workflow's error
/// (dispatch, read-back or audit), or what a failed subnet addition left behind.
// NOT cancel-safe: cancelled after a request is sent, the router stays changed and the
// read-back verification never runs; between the two changes of a subnet the removal never
// runs.
#[inline]
pub async fn apply(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    option: &SegmentOption,
) -> CoreResult<CliChangeResult, OptionError> {
    if let SegmentOption::Ipv6Subnet(subnet) = option {
        return subnet_add::apply(changes, router, subnet).await;
    }
    let operation = plan::plan(router, option).await?;
    Ok(changes.apply_cli(plan::request(&operation)?).await?)
}
