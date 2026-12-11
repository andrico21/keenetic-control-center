//! File sharing and media: the SMB server and its shares, `WebDAV`, the DLNA server, the torrent
//! client, `udpxy` and the printers.
//!
//! Evidence: a KN-1811 on 5.1.10 answers `show rc cifs` (`automount`, `permissive`),
//! `show cifs`, `show rc printer` and `show printers` (captured); it keeps no share, directory or
//! other setting, and the manuals list DLNA, the torrent client and `udpxy` as absent on that
//! model, so their shapes are built from the catalog and marked assumed.
//!
//! Every write is one catalog-validated line, read back from the running configuration by its own
//! words with the lines beside it. An application the router lacks is refused before anything is
//! sent. Anything that opens files to more of the network is a management change: confirmed and
//! run under the router's recovery timer. The services that run the applications are switched
//! through [`crate::services`], which is where that rule lives for them.

pub mod app;
mod directory;
mod mount;
mod plan;
pub mod setting;
mod setting_plan;
pub mod share;
pub mod state;
pub mod switch;

use core::result::Result as CoreResult;

use kcc_app::workflow::{ChangeSet, CliChangeRequest, CliChangeResult, WorkflowError};

use self::{app::App, setting::Setting, share::ShareSpec, state::Applications, switch::Switch};
use crate::{
    ChangeOp, DomainDescriptor, DomainId, OperationDescriptor, Result, RouterCtx, descriptor,
    ntce::line, services,
};

/// The writes of the applications.
///
/// Registered at `Write` and carrying their management class in the plan, as the segment speed
/// limit does: a change that opens files to more of the network is a management change, a change
/// that closes them is not.
const WRITES: &[OperationDescriptor] = &[
    descriptor::write("service", "service cifs"),
    descriptor::write("switch", "cifs automount"),
    descriptor::write("setting", "dlna port"),
    descriptor::write("share", "cifs share"),
    descriptor::write("directory", "dlna directory"),
];

/// The applications' domain metadata. Its read is not a registry read: it reads a node of each
/// application the router may lack, and the users beside them.
pub const DESCRIPTOR: DomainDescriptor = DomainDescriptor {
    id: DomainId::Applications,
    read_ops: &[],
    write_ops: WRITES,
    required_components: &[],
};

/// Reads the applications for the page.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Applications> {
    state::read(router).await
}

/// Plans starting or stopping the service that runs `app`: a management change in both
/// directions, as for the router's own management services.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] for an application the router lacks and for
/// `WebDAV`, which has no service of its own.
#[inline]
pub fn plan_service(router: &RouterCtx, app: App, on: bool) -> Result<ChangeOp> {
    plan::require(router, app)?;
    let name = app.service().ok_or_else(|| line::invalid("app"))?;
    services::plan_service(router, name, on)
}

/// Plans switching `switch` on or off; a printer's switch names the printer.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] for a switch of an application the router lacks,
/// [`crate::DomainError::ItemAbsent`] for a printer the router does not list, and the read's
/// errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
#[inline]
pub async fn plan_switch(
    router: &RouterCtx,
    switch: Switch,
    printer: Option<&str>,
    on: bool,
) -> Result<ChangeOp> {
    switch::plan(router, switch, printer, on).await
}

/// Plans setting `setting` to `value`.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] for an application the router lacks and for a
/// value the setting does not take, [`crate::DomainError::ItemAbsent`] for an interface the
/// router does not list, and the read's errors.
// NOT cancel-safe: see [`plan_switch`].
#[inline]
pub async fn plan_setting(router: &RouterCtx, setting: Setting, value: &str) -> Result<ChangeOp> {
    setting_plan::plan(router, setting, value).await
}

/// Whether the router's catalog has a `no` form that returns `setting` to the router's default.
#[inline]
#[must_use]
pub fn can_reset(router: &RouterCtx, setting: Setting) -> bool {
    setting_plan::can_reset(router, setting)
}

/// Plans returning `setting` to the router's default.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router holds no value for it, and the
/// errors of [`plan_setting`].
// NOT cancel-safe: see [`plan_switch`].
#[inline]
pub async fn plan_reset(router: &RouterCtx, setting: Setting) -> Result<ChangeOp> {
    setting_plan::reset(router, setting).await
}

/// Plans adding the share `spec` describes.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemExists`] when a share has the label, and the errors of
/// [`plan_setting`].
// NOT cancel-safe: see [`plan_switch`].
#[inline]
pub async fn plan_share_add(router: &RouterCtx, spec: &ShareSpec) -> Result<ChangeOp> {
    share::add(router, spec).await
}

/// Plans removing the share the router lists as `label`.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no such share, and the
/// read's errors.
// NOT cancel-safe: see [`plan_switch`].
#[inline]
pub async fn plan_share_remove(router: &RouterCtx, label: &str) -> Result<ChangeOp> {
    share::remove(router, label).await
}

/// Plans adding `place` to the places the DLNA server serves.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemExists`] when the server serves it, and the errors of
/// [`plan_setting`].
// NOT cancel-safe: see [`plan_switch`].
#[inline]
pub async fn plan_directory_add(router: &RouterCtx, place: &str) -> Result<ChangeOp> {
    directory::add(router, place).await
}

/// Plans removing the directory the router lists as `place`.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the server serves no such directory, and the
/// read's errors.
// NOT cancel-safe: see [`plan_switch`].
#[inline]
pub async fn plan_directory_remove(router: &RouterCtx, place: &str) -> Result<ChangeOp> {
    directory::remove(router, place).await
}

/// The protected request of a plan: each line read back, with the rows beside it; a service
/// toggle is read back as the services do.
///
/// # Errors
///
/// Returns [`crate::DomainError::InvalidResponse`] when a line cannot be given a read-back of its
/// own.
#[inline]
pub fn change_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    if operation.commands.is_empty() {
        services::change_request(operation)
    } else {
        line::labelled(operation, "applications")
    }
}

/// Executes a plan through the protected workflow, which reads each line back from the router
/// before it audits the change.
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
    changes.apply_cli(change_request(operation)?).await
}
