//! Dynamic DNS: the profiles that keep a domain name pointed at the router's address.
//!
//! A profile is a service (`type`), a domain name, an account and the options of the
//! update. The router lists its profiles in `show rc dyndns`, how each update went in
//! `show dyndns` and the services it can update in `show dyndns updaters`. The profile
//! password is a secret: no read keeps it, no log or audit entry carries it, and the Web
//! shows only whether it is set.

use core::result::Result as CoreResult;

use kcc_app::workflow::{ChangeSet, CliChangeRequest, CliChangeResult};
use serde_json::json;

use crate::{
    ChangeOp, DomainDescriptor, DomainId, OperationDescriptor, Result, RouterCtx, descriptor,
};

/// Adding a profile, and what a failure leaves.
pub mod add;
/// A profile to create.
pub mod create;
/// The profiles, their update state and the services, as the router reports them.
pub mod models;
/// Plans for one profile the router lists.
pub mod plan;
/// The reads of the dynamic DNS.
pub mod read;
/// The options of a profile.
pub mod setting;
/// The validated values of a profile.
pub mod values;

/// Dynamic DNS write inventory.
const WRITES: &[OperationDescriptor] = &[
    descriptor::write("create", "dyndns profile"),
    descriptor::write("remove", "dyndns profile"),
    descriptor::write("service", "dyndns profile type"),
    descriptor::write("domain", "dyndns profile domain"),
    descriptor::write("username", "dyndns profile username"),
    descriptor::write("password", "dyndns profile password"),
    descriptor::write("url", "dyndns profile url"),
    descriptor::write("send_address", "dyndns profile send-address"),
    descriptor::write("update_interval", "dyndns profile update-interval"),
];

/// Dynamic DNS domain metadata.
///
/// The three reads ([`read::profiles`], [`read::state`], [`read::updaters`]) are not registry
/// reads: the capture tool's fixed item list does not ask them (its paths file does), and the
/// registry's reads are the ones that list covers.
pub const DESCRIPTOR: DomainDescriptor = DomainDescriptor {
    id: DomainId::Dyndns,
    read_ops: &[],
    write_ops: WRITES,
    required_components: &[],
};

/// Plans a new profile: its options and its service, as the lines
/// [`apply_create`] sends, with the risk and permission of the addition.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] when the service is not one of the router's
/// catalog, the password breaks the catalog's bounds, or the router lists a profile of the
/// same name up to letter case; [`crate::DomainError::InvalidCliToken`] for a value that is
/// not one CLI word; and the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_create(router: &RouterCtx, spec: &create::ProfileSpec) -> Result<ChangeOp> {
    create::whole(router, spec).await
}

/// Adds the profile `spec` describes, as the plan of [`plan_create`] and the removal of a
/// profile that fails to be made.
///
/// The options are sent as changes of their own, each read back, and the service last, as
/// the line that sets the profile going. A change that fails is followed by the removal of
/// the profile when the addition made it.
///
/// # Errors
///
/// Returns [`add::AddError::Domain`] for what [`plan_create`] refuses, and otherwise the error that
/// says what is left on the router: [`add::AddError::NotCreated`], [`add::AddError::Removed`],
/// [`add::AddError::NotRemoved`], [`add::AddError::NotOurs`] or [`add::AddError::Unread`].
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the
// removal never runs.
#[inline]
pub async fn apply_create(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &create::ProfileSpec,
) -> CoreResult<CliChangeResult, add::AddError> {
    add::apply(changes, router, spec).await
}

/// Converts the plan of one option or of a removal into a protected CLI request.
#[inline]
#[must_use]
pub fn change_request(operation: &ChangeOp) -> CliChangeRequest {
    CliChangeRequest::new(
        operation.commands.clone(),
        operation.verify.clone(),
        operation.permission,
        json!({"operation": "dyndns"}),
    )
}
