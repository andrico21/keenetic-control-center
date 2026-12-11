//! The call history and the phone book: private tables read one bounded page at a time, and the
//! clear of the history.
//!
//! Both tables hold phone numbers and names. A page is at most [`super::rows::MAX_PAGE`] rows, the
//! rows keep only scalar members and print none in `Debug`, and nothing here logs a value. The
//! shapes of both tables are assumed (the capture lists no row): each row is read as the text of
//! its scalar members.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_rci::RciError;
use serde_json::json;

use super::{
    line,
    rows::{self, Page, Rows},
};
use crate::{ChangeOp, DomainError, Result, RouterCtx};

/// Reads one page of the call history.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] when the router's catalog has no call history, and
/// the read's errors ([`crate::DomainError::Rci`], [`crate::DomainError::InvalidResponse`]); a
/// router that answers "not found" gives an empty page.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only request; cancellation changes nothing on the router.
pub(super) async fn calls(router: &RouterCtx, page: Page) -> Result<Rows> {
    table(router, "show nvox call-history", page).await
}

/// Reads one page of the phone book.
///
/// # Errors
///
/// As [`calls`].
// NOT cancel-safe: see [`calls`].
pub(super) async fn contacts(router: &RouterCtx, page: Page) -> Result<Rows> {
    table(router, "show nvox phonebook", page).await
}

/// Reads one page of the table `path`; a router that answers "not found" holds no such table, and
/// the page is empty.
///
/// # Errors
///
/// As [`calls`].
// NOT cancel-safe: see [`calls`].
async fn table(router: &RouterCtx, path: &str, page: Page) -> Result<Rows> {
    if router.catalog.lookup(path).is_none() {
        return Err(line::unknown(path));
    }
    let words: Vec<&str> = path.split(' ').collect();
    match rows::read(router, &words, page).await {
        Err(DomainError::Rci(RciError::NotFound)) => Ok(Rows {
            offset: page.offset,
            rows: Vec::new(),
            more: false,
        }),
        other => other,
    }
}

/// Plans clearing the call history: every call is deleted, which no read can bring back.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] when the router's catalog lacks the command.
#[inline]
pub(super) fn plan_clear(router: &RouterCtx) -> Result<ChangeOp> {
    let mut operation = line::command(
        router,
        ("nvox call-history clear", &json!({})),
        "nvox call-history clear".to_owned(),
        false,
    )?;
    operation.risk = Risk::Destructive;
    operation.permission = Permission::Destructive;
    Ok(operation)
}
