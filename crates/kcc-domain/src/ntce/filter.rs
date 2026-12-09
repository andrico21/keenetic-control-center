//! The application filter's planners: a profile that exists (changed, removed), a profile to add
//! and the assignments of profiles to clients and segments.

use core::result::Result as CoreResult;

use kcc_app::workflow::{ChangeSet, CliChangeResult};
use kcc_rci::{Mac, ObjectName};

use super::{
    assign,
    profile::{self, ProfileEdit},
    profile_add::{self, ProfileAddError, ProfileSpec},
};
use crate::{ChangeOp, Result, RouterCtx};

/// Plans one change of the application filter profile `name`.
///
/// # Errors
///
/// As [`profile::ProfileEdit`]'s planner: [`crate::DomainError::ItemAbsent`],
/// [`crate::DomainError::ItemExists`], [`crate::DomainError::Validation`],
/// [`crate::DomainError::InvalidCliToken`] and the read's errors.
// NOT cancel-safe: see [`super::plan_qos`].
#[inline]
pub async fn plan_profile_edit(
    router: &RouterCtx,
    name: &str,
    change: &ProfileEdit,
) -> Result<ChangeOp> {
    profile::edit(router, name, change).await
}

/// Plans removing the application filter profile `name`.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no such profile,
/// [`crate::DomainError::FilterProfileInUse`] while a client or segment is assigned it, and
/// the read's and the catalog's errors.
// NOT cancel-safe: see [`super::plan_qos`].
#[inline]
pub async fn plan_profile_remove(router: &RouterCtx, name: &str) -> Result<ChangeOp> {
    profile::remove(router, name).await
}

/// Plans the addition of the application filter profile `spec` describes: the lines of both
/// changes, for the risk and permission the caller checks.
///
/// # Errors
///
/// As [`profile_add::ProfileSpec`]'s planner: [`crate::DomainError::ItemExists`],
/// [`crate::DomainError::InvalidCliToken`], [`crate::DomainError::Validation`] and the read's
/// errors.
// NOT cancel-safe: see [`super::plan_qos`].
#[inline]
pub async fn plan_profile_add(router: &RouterCtx, spec: &ProfileSpec) -> Result<ChangeOp> {
    profile_add::plan_add(router, spec).await
}

/// Adds the application filter profile `spec` describes: built and read back first, switched
/// on second, removed again when a change fails and the profile still holds what the addition
/// set.
///
/// # Errors
///
/// Returns [`ProfileAddError::Domain`] for what [`plan_profile_add`] refuses, and otherwise
/// the error that says what is left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
#[inline]
pub async fn apply_profile_add(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &ProfileSpec,
) -> CoreResult<CliChangeResult, ProfileAddError> {
    profile_add::apply(changes, router, spec).await
}

/// Plans assigning the profile `profile` to the client `mac`.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no such profile,
/// [`crate::DomainError::ItemExists`] when the client has it, [`crate::DomainError::Validation`]
/// for an address no client has, an empty whitelist and a line the catalog refuses, and the
/// read's errors.
// NOT cancel-safe: see [`super::plan_qos`].
#[inline]
pub async fn plan_assign_host(router: &RouterCtx, mac: Mac, profile: &str) -> Result<ChangeOp> {
    assign::host(router, mac, profile).await
}

/// Plans removing the assignment of the client `mac`; `expected` names the profile it must
/// have.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no such assignment, and
/// the read's and the catalog's errors.
// NOT cancel-safe: see [`super::plan_qos`].
#[inline]
pub async fn plan_remove_assign_host(
    router: &RouterCtx,
    mac: Mac,
    expected: Option<&str>,
) -> Result<ChangeOp> {
    assign::remove_host(router, mac, expected).await
}

/// Plans assigning the profile `profile` to the segment `interface`, as a management change.
///
/// # Errors
///
/// As [`plan_assign_host`], for the interface in place of the address.
// NOT cancel-safe: see [`super::plan_qos`].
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
// NOT cancel-safe: see [`super::plan_qos`].
#[inline]
pub async fn plan_remove_assign_interface(
    router: &RouterCtx,
    interface: &ObjectName,
    expected: Option<&str>,
) -> Result<ChangeOp> {
    assign::remove_interface(router, interface, expected).await
}
