//! The traffic analyser and `IntelliQoS`: the application tables and the per-client usage, the
//! application filter profiles and their assignments, `IntelliQoS` and the upstream rate limits.
//!
//! Evidence: a KN-1811 on 5.1.10 answers `show ntce applications|attributes|groups|groupsets|
//! hosts|oses|status` and `show rc ntce` (captured); it refuses `show ntce chart`, `group-summary`,
//! `rrd` and `summary`, which kcc therefore does not read. The router's tables are large (the
//! application table holds thousands of rows), so each read is one page. `ntce stats` is runtime
//! state of the analyser, not configuration.
//!
//! Every write is one catalog-validated line, read back from the running configuration by its own
//! words with the rows beside it. A profile is added as a build and a second change that switches
//! it on, and a failed addition removes the profile only when it still holds what the addition
//! set. Assigning a profile to a segment, and any upstream rate limit, are management changes:
//! confirmed and run under the router's recovery timer. The keyword filter (`ip hotspot
//! filter`, in [`keyword`]) is planned the same way.

mod assign;
pub mod browse;
pub mod configured;
pub mod filter;
pub mod keyword;
pub(crate) mod line;
pub mod profile;
pub mod profile_add;
pub mod qos;
pub mod status;
pub mod upstream;

use core::result::Result as CoreResult;

use kcc_app::workflow::{ChangeSet, CliChangeRequest, CliChangeResult, WorkflowError};
use kcc_rci::ObjectName;

use self::{
    browse::{Listing, Page, Table, hosts::HostUsage},
    configured::Configuration,
    qos::Flag,
    status::Status,
    upstream::{Direction, Rate},
};
use crate::{
    ChangeOp, DomainDescriptor, DomainId, OperationDescriptor, Result, RouterCtx, descriptor,
};

/// The writes of `ntce`.
///
/// An upstream rate limit and an assignment to a segment are registered at `Write` and carry
/// their management class in the plan, as the segment speed limit does: a set is a management
/// change, a removal of an upstream limit is not.
const WRITES: &[OperationDescriptor] = &[
    descriptor::write("qos", "ntce qos enable"),
    descriptor::write("qos_priority", "ntce qos category priority"),
    descriptor::write("analyser_flag", "ntce memory-watcher"),
    descriptor::write("upstream_limit", "ntce upstream rate-limit input"),
    descriptor::write("profile_add", "ntce filter profile"),
    descriptor::write("profile_edit", "ntce filter profile type"),
    descriptor::write("profile_remove", "ntce filter profile"),
    descriptor::write("assign_host", "ntce filter assign host"),
    descriptor::write("assign_interface", "ntce filter assign interface"),
    descriptor::write("keyword_profile_add", "ip hotspot filter profile"),
    descriptor::write(
        "keyword_profile_edit",
        "ip hotspot filter profile description",
    ),
    descriptor::write("keyword_profile_remove", "ip hotspot filter profile"),
    descriptor::write("keyword_assign_host", "ip hotspot filter assign host"),
    descriptor::write(
        "keyword_assign_interface",
        "ip hotspot filter assign interface",
    ),
];

/// `ntce` domain metadata. Its reads are not registry reads: they page and so cannot be
/// replayed by the capture tool's fixed list.
pub const DESCRIPTOR: DomainDescriptor = DomainDescriptor {
    id: DomainId::Ntce,
    read_ops: &[],
    write_ops: WRITES,
    required_components: &[],
};

/// Reads the `ntce` configuration: `IntelliQoS`, the upstream limits, the filter profiles and
/// their assignments.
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

/// Reads one page of a reference table of the analyser.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only request; cancellation changes nothing on the router.
#[inline]
pub async fn read_table(
    router: &RouterCtx,
    table: Table,
    page: Page,
) -> Result<Listing<browse::Entry>> {
    browse::table(router, table, page).await
}

/// Reads one page of the clients of the traffic table and what each used.
///
/// # Errors
///
/// As [`read_table`].
// NOT cancel-safe: see [`read_table`].
#[inline]
pub async fn read_hosts(router: &RouterCtx, page: Page) -> Result<Listing<HostUsage>> {
    browse::hosts::read(router, page).await
}

/// Reads the analyser's counters.
///
/// # Errors
///
/// As [`read_table`].
// NOT cancel-safe: see [`read_table`].
#[inline]
pub async fn read_status(router: &RouterCtx) -> Result<Status> {
    status::read(router).await
}

/// Plans switching application classification and prioritisation on or off.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] when the catalog refuses the line, and the
/// read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single download.
#[inline]
pub async fn plan_qos(router: &RouterCtx, on: bool) -> Result<ChangeOp> {
    qos::enabled(router, on).await
}

/// Plans the priority of the `IntelliQoS` category `category`, which the router must list.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] for a priority of zero and a category the
/// catalog has no keyword for, [`crate::DomainError::ItemAbsent`] when the router does not list
/// the category, and the read's errors.
// NOT cancel-safe: see [`plan_qos`].
#[inline]
pub async fn plan_qos_priority(
    router: &RouterCtx,
    category: &str,
    priority: u32,
) -> Result<ChangeOp> {
    qos::priority(router, category, priority).await
}

/// Plans returning the priority of the category `category` to the router's default.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no priority of the
/// category, [`crate::DomainError::Validation`] when the catalog refuses the line, and the
/// read's errors.
// NOT cancel-safe: see [`plan_qos`].
#[inline]
pub async fn plan_qos_priority_reset(router: &RouterCtx, category: &str) -> Result<ChangeOp> {
    qos::reset_priority(router, category).await
}

/// Plans switching one of the analyser's switches on or off.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] when the catalog refuses the line.
#[inline]
pub fn plan_flag(router: &RouterCtx, flag: Flag, on: bool) -> Result<ChangeOp> {
    qos::flag(router, flag, on)
}

/// Plans the upstream rate limit of `direction` on `interface`, as a management change.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router does not list the interface,
/// [`crate::DomainError::Validation`] when the catalog refuses the line, and the read's errors.
// NOT cancel-safe: see [`plan_qos`].
#[inline]
pub async fn plan_upstream_limit(
    router: &RouterCtx,
    interface: &ObjectName,
    direction: Direction,
    rate: Rate,
) -> Result<ChangeOp> {
    upstream::set(router, interface, direction, rate).await
}

/// Plans removing the upstream rate limit of `direction` on `interface`.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no such limit,
/// [`crate::DomainError::Validation`] when the catalog refuses the line, and the read's errors.
// NOT cancel-safe: see [`plan_qos`].
#[inline]
pub async fn plan_upstream_remove(
    router: &RouterCtx,
    interface: &ObjectName,
    direction: Direction,
) -> Result<ChangeOp> {
    upstream::remove(router, interface, direction).await
}

/// The protected request of an `ntce` plan: each line read back from the running configuration,
/// with the rows beside it.
///
/// # Errors
///
/// Returns [`crate::DomainError::InvalidResponse`] when a line cannot be given a read-back of its
/// own.
#[inline]
pub fn change_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    line::request(operation)
}

/// Executes an `ntce` plan through the protected workflow, which reads each line back from the
/// running configuration, with the rows beside it, before it audits the change.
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
