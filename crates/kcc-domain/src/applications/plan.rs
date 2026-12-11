//! What every planner of the applications shares: the refusal of an application the router
//! lacks, the printers the router lists and the risk a plan is raised to.

use kcc_catalog::{Risk, ValidationIssue};

use super::{app::App, state};
use crate::{ChangeOp, DomainError, Result, RouterCtx};

/// Refuses `app` on a router that lacks it, before anything is sent.
///
/// The manuals may document it for the model while the router was probed without it, or the
/// firmware's catalog has no command for it.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] with an unknown path.
pub(super) fn require(router: &RouterCtx, app: App) -> Result<()> {
    let probe = app.probe();
    if router.catalog.lookup(probe).is_some() && !router.catalog.lacks(probe) {
        Ok(())
    } else {
        Err(DomainError::Validation {
            issues: vec![ValidationIssue::UnknownPath {
                path: probe.to_owned(),
            }],
        })
    }
}

/// The id of the printer the router lists as exactly `typed`, configured or merely listed.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the router has no printers,
/// [`DomainError::ItemAbsent`] when it lists no printer with this id and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only.
pub(super) async fn printer(router: &RouterCtx, typed: &str) -> Result<String> {
    if router.catalog.lookup("printer").is_none() {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::UnknownPath {
                path: "printer".to_owned(),
            }],
        });
    }
    state::complete(router)
        .await?
        .printers
        .into_iter()
        .map(|found| found.id)
        .find(|id| id == typed)
        .ok_or(DomainError::ItemAbsent)
}

/// `operation` raised to `risk` when that is higher than the plan's own.
pub(super) fn at_least(mut operation: ChangeOp, risk: Risk) -> ChangeOp {
    operation.risk = operation.risk.max(risk);
    operation
}
