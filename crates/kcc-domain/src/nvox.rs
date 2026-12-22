//! Telephony: the DECT base and its handsets, the phone ports and the SIP lines, call
//! forwarding and dial rules, the phone book and the call history.
//!
//! Evidence: a KN-1811 on 5.1.10 answers `show rc nvox` and `show nvox status|info|fxs|fxs-ports|
//! cadences|license` (captured). Its call history, phone book, handset list and line
//! registrations are private and were not captured: their shapes are assumed and read as rows of
//! text. A manual's `nvox-sip`, `nvox-fxs`, `nvox-phone` and `nvox-sip-common` sub-contexts are
//! places the catalog now understands, so every option below `nvox` that has a catalog command
//! and a value to set is one row of the table of options.
//!
//! Every write is one catalog-validated line, read back from the running configuration by its own
//! words with the lines beside it. A SIP password and the DECT PIN are credentials: no read keeps
//! them, no log, audit entry or error carries them, and a change is read back by the credential's
//! replacement. A SIP line is added disabled and enabled by a second change, and a failed addition
//! removes the line only when it still holds what the addition set. The DECT base registers and
//! pages handsets through the hardware, which kcc does not drive; call history and the phone book
//! are read a bounded page at a time and the history is cleared as a destructive change.

pub mod arg;
pub mod call_filter;
pub mod configured;
mod history;
mod line;
pub mod live;
pub mod rows;
pub mod scope;
pub mod setting;
pub mod sip_add;
pub mod spec;
mod specs;

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeRequest, CliChangeResult, WorkflowError},
};
use kcc_catalog::Risk;

use self::{
    call_filter::{EntryChange, FilterList, LineFilter},
    configured::Configuration,
    live::Live,
    rows::{Page, Rows},
    setting::Change,
    sip_add::{LineAddError, LineSpec},
};
use crate::{
    ChangeOp, DomainDescriptor, DomainId, OperationDescriptor, Result, RouterCtx, descriptor,
};

/// The writes of `nvox`: any option of the table (a SIP line's account, the DECT base, a phone
/// port, forwarding, dial rules, call history), adding and removing a SIP line, and clearing the
/// call history.
///
/// An option is registered at `Write`; the DECT PIN carries the catalog's management class in its
/// plan.
const WRITES: &[OperationDescriptor] = &[
    descriptor::write("option", "nvox"),
    descriptor::write("line_add", "nvox sip"),
    descriptor::write("line_remove", "nvox sip"),
    descriptor::write("filter_add", "nvox sip"),
    descriptor::write("filter_remove", "nvox sip"),
    descriptor::write("filter_edit", "nvox sip"),
    descriptor::operation(
        "history_clear",
        "nvox call-history clear",
        Risk::Destructive,
        Permission::Destructive,
    ),
];

/// `nvox` domain metadata. Its reads are not registry reads: the tables page, and the capture
/// tool's fixed list covers the rest.
pub const DESCRIPTOR: DomainDescriptor = DomainDescriptor {
    id: DomainId::Nvox,
    read_ops: &[],
    write_ops: WRITES,
    required_components: &[],
};

/// Reads the `nvox` configuration.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
#[inline]
pub async fn read_configuration(router: &RouterCtx) -> Result<Configuration> {
    configured::read(router).await
}

/// Reads what the telephony service reports about itself.
///
/// # Errors
///
/// As [`read_configuration`].
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn read_live(router: &RouterCtx) -> Result<Live> {
    live::read(router).await
}

/// Reads one page of the call history.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] when the router has no call history, and the read's
/// errors.
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn read_calls(router: &RouterCtx, page: Page) -> Result<Rows> {
    history::calls(router, page).await
}

/// Reads one page of the phone book.
///
/// # Errors
///
/// As [`read_calls`].
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn read_contacts(router: &RouterCtx, page: Page) -> Result<Rows> {
    history::contacts(router, page).await
}

/// Plans `change` of the option `key` (see [`spec::find`]), for the item `item` when the option's
/// scope names one.
///
/// # Errors
///
/// See [`setting::Change`]: [`crate::DomainError::Validation`] for an unknown option, a value out
/// of its bounds or a command the router lacks, [`crate::DomainError::ItemAbsent`] for an item the
/// router does not list or an option that is not set, [`crate::DomainError::ItemExists`] for a set
/// to the value the option has, and the read's errors.
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn plan_option(
    router: &RouterCtx,
    key: &str,
    item: Option<&str>,
    change: &Change,
) -> Result<ChangeOp> {
    setting::plan(router, key, item, change).await
}

/// Reads the incoming call filter of every SIP line.
///
/// # Errors
///
/// As [`read_configuration`].
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn read_call_filters(router: &RouterCtx) -> Result<Vec<LineFilter>> {
    call_filter::read(router).await
}

/// Plans `change` of one number of the list `list` of the SIP line `line`: the line that sets the
/// whole list, or the `no` form when the last number goes.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] for a line the router does not list with that exact
/// spelling and a number the list does not hold, [`crate::DomainError::ItemExists`] for a number
/// it holds, [`crate::DomainError::Validation`] for a list that would outgrow its option or a
/// command the router lacks, and the read's errors.
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn plan_filter_entry(
    router: &RouterCtx,
    line: &str,
    list: FilterList,
    change: &EntryChange,
) -> Result<ChangeOp> {
    call_filter::plan::plan(router, line, list, change).await
}

/// Plans adding the SIP line `spec` describes: the lines of both changes.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemExists`] when the router lists a line of that id,
/// [`crate::DomainError::Validation`] for an id or a value the domain or the catalog refuses, and
/// the read's errors.
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn plan_line_add(router: &RouterCtx, spec: &LineSpec) -> Result<ChangeOp> {
    sip_add::plan::plan_whole(router, spec).await
}

/// Adds the SIP line `spec` describes: built disabled, then enabled when asked, and removed again
/// when a change fails and the line still holds what the addition set.
///
/// # Errors
///
/// As [`plan_line_add`], as [`LineAddError::Domain`]; any other failure ends as
/// [`LineAddError::NotCreated`], [`LineAddError::Removed`], [`LineAddError::NotRemoved`],
/// [`LineAddError::NotOurs`] or [`LineAddError::Unread`], saying what is left on the router.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the removal
// never runs.
#[inline]
pub async fn apply_line_add(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    spec: &LineSpec,
) -> CoreResult<CliChangeResult, LineAddError> {
    sip_add::apply(changes, router, spec).await
}

/// Plans removing the SIP line the router lists as `id`.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router does not list the line,
/// [`crate::DomainError::Validation`] when the catalog refuses the line, and the read's errors.
// NOT cancel-safe: see [`read_configuration`].
#[inline]
pub async fn plan_line_remove(router: &RouterCtx, id: &str) -> Result<ChangeOp> {
    sip_add::plan::plan_remove(router, id).await
}

/// Plans clearing the call history, a destructive change.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] when the router's catalog lacks the command.
#[inline]
pub fn plan_history_clear(router: &RouterCtx) -> Result<ChangeOp> {
    history::plan_clear(router)
}

/// The protected request of an `nvox` plan: each line read back from the running configuration
/// with the lines beside it.
///
/// # Errors
///
/// Returns [`crate::DomainError::InvalidResponse`] when a line cannot be given a read-back of its
/// own.
#[inline]
pub fn change_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    line::request(operation)
}

/// Executes an `nvox` plan through the protected workflow, which reads each line back before it
/// audits the change.
///
/// # Errors
///
/// Returns an error when the change workflow fails: dispatch, read-back or audit (a
/// [`WorkflowError`]).
// NOT cancel-safe: cancelled after the CLI request is sent, the router stays changed and the
// read-back verification never runs.
#[inline]
pub async fn apply(
    changes: &mut ChangeSet,
    operation: &ChangeOp,
) -> CoreResult<CliChangeResult, WorkflowError> {
    changes.apply_cli(line::request(operation)?).await
}
