//! The keyword filter: `ip hotspot filter` profiles that block the domains of a keyword group
//! (`object-group`) for the clients and segments they are assigned to.
//!
//! The filter is the router's Domain keyword filtering system component (`keyword-filter`):
//! a router without it lists nothing and every plan refuses with
//! [`crate::DomainError::ComponentMissing`]. A group is read, never written: the keyword groups
//! are `object-group fqdn-keyword` and `object-group fqdn` lists.
//!
//! The application filter beside it shares the line machinery of [`super::line`] (one
//! catalog-validated line, a text read-back of the row with the rows beside it, the quoted
//! description), the management risk of an assignment to a segment ([`super::assign`]), the
//! schedule check, the refusal of a profile still assigned ([`crate::DomainError::FilterProfileInUse`])
//! and the compensation protocol of a profile addition. Its commands are other words
//! (`ip hotspot filter ...`, not `ntce filter ...`) and its profile has no kind and no rules of
//! its own: one keyword group, a schedule and a switch.
//!
//! Every write is read back from the running configuration by its own words with the rows
//! beside it. A profile is added as a build and a second change that switches it on, and a
//! failed addition removes the profile only when it still holds what the addition set.

pub mod add;
mod assign;
pub mod configured;
pub mod profile;

use core::result::Result as CoreResult;

use kcc_app::workflow::{ChangeSet, CliChangeRequest, CliChangeResult, WorkflowError};
use kcc_rci::{Mac, ObjectName};

use self::{
    add::{ProfileAddError, ProfileSpec},
    configured::Configuration,
    profile::ProfileEdit,
};
use super::line;
use crate::{ChangeOp, DomainError, Result, RouterCtx};

/// Reads the keyword filter configuration: the profiles, their assignments and the keyword
/// groups; empty when the router lacks the component.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
pub async fn read_configuration(router: &RouterCtx) -> Result<Configuration> {
    configured::read(router).await
}

/// The configuration of a router that has the component.
///
/// # Errors
///
/// Returns [`DomainError::ComponentMissing`] when the router lacks it, and the read's errors.
// NOT cancel-safe: see [`read_configuration`].
async fn installed(router: &RouterCtx) -> Result<Configuration> {
    let held = configured::read(router).await?;
    if held.installed {
        Ok(held)
    } else {
        Err(DomainError::ComponentMissing)
    }
}

/// Plans one change of the keyword filter profile `name`.
///
/// # Errors
///
/// Returns [`DomainError::ComponentMissing`], [`DomainError::ItemAbsent`] for a profile the
/// router does not list or nothing to clear, [`DomainError::ItemExists`] for a value it already
/// has, [`DomainError::Validation`] for a group or schedule the router does not list, a
/// description over [`profile::MAX_DESCRIPTION`] bytes and a line the catalog refuses,
/// [`DomainError::InvalidCliToken`] and the read's errors.
///
/// The plan is a management change when the profile is assigned to a segment whose management
/// verdict says so.
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn plan_edit(router: &RouterCtx, name: &str, change: &ProfileEdit) -> Result<ChangeOp> {
    profile::edit(router, name, change).await
}

/// Plans removing the keyword filter profile `name`.
///
/// # Errors
///
/// Returns [`DomainError::ComponentMissing`], [`DomainError::ItemAbsent`] when the router lists
/// no such profile, [`DomainError::FilterProfileInUse`] while a client or a segment is assigned
/// it, and the read's and the catalog's errors.
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn plan_remove(router: &RouterCtx, name: &str) -> Result<ChangeOp> {
    profile::remove(router, name).await
}

/// Plans the addition of the keyword filter profile `spec` describes: the lines of both
/// changes, for the risk and permission the caller checks.
///
/// # Errors
///
/// Returns [`DomainError::ComponentMissing`], [`DomainError::ItemExists`] when the router lists
/// a profile of that name, [`DomainError::InvalidCliToken`], [`DomainError::Validation`] and
/// the read's errors.
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn plan_add(router: &RouterCtx, spec: &ProfileSpec) -> Result<ChangeOp> {
    add::plan(router, spec).await
}

/// Adds the keyword filter profile `spec` describes: built and read back first, switched on
/// second, removed again when a change fails and the profile still holds what the addition set.
///
/// # Errors
///
/// Returns [`ProfileAddError::Domain`] for what [`plan_add`] refuses, and otherwise the error
/// that says what is left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
#[inline]
pub async fn apply_add(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &ProfileSpec,
) -> CoreResult<CliChangeResult, ProfileAddError> {
    add::apply(changes, router, spec).await
}

/// Plans assigning the profile `profile` to the client `mac`.
///
/// # Errors
///
/// Returns [`DomainError::ComponentMissing`], [`DomainError::ItemAbsent`] when the router lists
/// no such profile, [`DomainError::ItemExists`] when the client has it,
/// [`DomainError::Validation`] for an address no client has and a line the catalog refuses, and
/// the read's errors.
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn plan_assign_host(router: &RouterCtx, mac: Mac, profile: &str) -> Result<ChangeOp> {
    assign::host(router, mac, profile).await
}

/// Plans removing the assignment of the client `mac`; `expected` names the profile it must
/// have.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such assignment, and the
/// read's and the catalog's errors.
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn plan_remove_assign_host(
    router: &RouterCtx,
    mac: Mac,
    expected: Option<&str>,
) -> Result<ChangeOp> {
    assign::remove_host(router, mac, expected).await
}

/// Plans assigning the profile `profile` to the segment `interface`, at the management risk of
/// the interface.
///
/// # Errors
///
/// As [`plan_assign_host`], for the interface in place of the address.
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn plan_assign_interface(
    router: &RouterCtx,
    interface: &ObjectName,
    profile: &str,
) -> Result<ChangeOp> {
    assign::interface(router, interface, profile).await
}

/// Plans removing the assignment of the segment `interface`; `expected` names the profile it
/// must have.
///
/// # Errors
///
/// As [`plan_remove_assign_host`], for the interface in place of the address.
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn plan_remove_assign_interface(
    router: &RouterCtx,
    interface: &ObjectName,
    expected: Option<&str>,
) -> Result<ChangeOp> {
    assign::remove_interface(router, interface, expected).await
}

/// The protected request of a keyword filter plan: each line read back from the running
/// configuration, with the rows beside it.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a line cannot be given a read-back of its own.
#[inline]
pub fn change_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    request(operation)
}

/// The request of `operation`, labelled for the audit entry.
///
/// # Errors
///
/// As [`change_request`].
pub(crate) fn request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    line::labelled(operation, "ip hotspot filter")
}

/// Executes a keyword filter plan through the protected workflow, which reads each line back
/// from the running configuration, with the rows beside it, before it audits the change.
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
    changes.apply_cli(request(operation)?).await
}
