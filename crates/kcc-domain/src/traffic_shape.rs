//! Speed limits: the limit of one client, the limit of every unregistered client and the
//! limit of one segment, set and removed through `ip traffic-shape` and `interface ...
//! traffic-shape`.
//!
//! A client's limit is a row of the router keyed by the client's MAC address; the planners
//! name that key only, and the read-back finds the row by it, so another client's row never
//! stands for the one that was written. A segment's limit is the one `traffic-shape` line of
//! a bridge, and a change to a segment kcc itself reaches the router through is planned at
//! management risk like any other change that can cut kcc off; so is the limit of every
//! unregistered client, which may cover kcc's own path.
//!
//! Every plan is read back as the complete line it sets, with the other rows of its family
//! still configured.

mod line;
pub mod model;
mod plan;
mod read;

use core::result::Result as CoreResult;

use kcc_app::workflow::{ChangeSet, CliChangeResult, WorkflowError};
use kcc_rci::{Mac, ObjectName};

use self::model::{SegmentLimit, Shape, Shapes};
use crate::{ChangeOp, Result, RouterCtx};

/// Reads every speed limit the router keeps: the per-client limits, the limit of every
/// unregistered client and the limit of each segment.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
#[inline]
pub async fn read_shapes(router: &RouterCtx) -> Result<Shapes> {
    read::shapes(router).await
}

/// Plans the limit of the client `mac`: a new row, or the change of the row it has.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] when the catalog refuses the request, and the
/// read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_client(router: &RouterCtx, mac: Mac, shape: &Shape) -> Result<ChangeOp> {
    plan::host(router, mac, shape).await
}

/// Plans removing the limit of the client `mac`, named by the MAC address as the router
/// lists it.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no limit of `mac`,
/// [`crate::DomainError::ItemAmbiguous`] when it lists more than one, the read's errors
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]) and
/// [`crate::DomainError::Validation`] when the catalog refuses the request.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_remove_client(router: &RouterCtx, mac: Mac) -> Result<ChangeOp> {
    plan::remove_host(router, mac).await
}

/// Plans the limit of every unregistered client, as a management change.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] when the catalog refuses the request, or when
/// `shape` has a schedule, which this limit does not take, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_unregistered(router: &RouterCtx, shape: &Shape) -> Result<ChangeOp> {
    plan::unregistered(router, shape).await
}

/// Plans removing the limit of every unregistered client.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router keeps no such limit, the
/// read's errors and [`crate::DomainError::Validation`] when the catalog refuses the request.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_remove_unregistered(router: &RouterCtx) -> Result<ChangeOp> {
    plan::remove_unregistered(router).await
}

/// Plans the limit of one segment at the management risk of its interface.
///
/// The risk is [`crate::interfaces::detect_management`], computed here for the row the name
/// resolves to; a management change runs inside its recovery bracket like every other one.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router does not list the interface,
/// [`crate::DomainError::Validation`] when it is not a bridge, and when the catalog refuses
/// the request, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
pub async fn plan_segment(router: &RouterCtx, limit: &SegmentLimit) -> Result<ChangeOp> {
    plan::interface(router, limit).await
}

/// Plans removing the limit of the segment `interface`: at the management risk of a bridge,
/// and as a management change for a limit left on any other interface.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router keeps no limit for the
/// interface, [`crate::DomainError::ItemAmbiguous`] when it lists it twice, the read's errors
/// and [`crate::DomainError::Validation`] when the catalog refuses the request.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
pub async fn plan_remove_segment(router: &RouterCtx, interface: &ObjectName) -> Result<ChangeOp> {
    plan::remove_interface(router, interface).await
}

/// Executes a speed-limit plan through the protected workflow, which reads each line back
/// from the running configuration and a client's row from `show rc`, by MAC address, before
/// it audits the change.
///
/// # Errors
///
/// Returns an error when the change workflow fails: dispatch, read-back or audit (a
/// [`WorkflowError`]).
// NOT cancel-safe: cancelled after the CLI request is sent, the router stays changed
// and the read-back verification never runs.
#[inline]
pub async fn apply(
    changes: &mut ChangeSet,
    operation: &ChangeOp,
) -> CoreResult<CliChangeResult, WorkflowError> {
    changes.apply_cli(line::request(operation)?).await
}
