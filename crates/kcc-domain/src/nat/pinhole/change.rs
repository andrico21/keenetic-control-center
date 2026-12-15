//! Catalog-validated pinhole changes.

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeRequest, CliChangeResult, WorkflowError},
};

use super::{
    model::Pinhole,
    read::{Row, from_lines},
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    firewall::ipv6::line::beside,
    interfaces::listed,
    ntce::line::labelled,
    system::setting::{Lines, plan, running_lines},
};

/// Plans adding `pinhole`; its interface, when it names one, must be listed with exactly that
/// spelling.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no interface of that name,
/// [`DomainError::ItemExists`] when the router lists the pinhole already,
/// [`DomainError::ItemAmbiguous`] when a listed row begins with its words (the read-back could
/// not tell the addition from that row),
/// [`DomainError::Validation`] when the catalog refuses the line, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
#[inline]
pub async fn plan_add(router: &RouterCtx, pinhole: &Pinhole) -> Result<ChangeOp> {
    let planned = resolved(router, pinhole).await?;
    let lines = running_lines(router).await?;
    if from_lines(&lines)
        .iter()
        .any(|row| row.pinhole.as_ref() == Some(&planned))
    {
        return Err(DomainError::ItemExists);
    }
    let own = planned.words();
    if from_lines(&lines)
        .iter()
        .any(|row| row.words.starts_with(&own))
    {
        return Err(DomainError::ItemAmbiguous);
    }
    let words = line(&own);
    command(router, &lines, &words, false)
}

/// Plans removing `pinhole`, which the router must list exactly once and no other listed
/// pinhole extends; the line is the router's own row.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such pinhole,
/// [`DomainError::ItemAmbiguous`] when it lists it twice or another row begins with its
/// words, and as [`plan_add`] otherwise.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
#[inline]
pub async fn plan_remove(router: &RouterCtx, pinhole: &Pinhole) -> Result<ChangeOp> {
    let planned = resolved(router, pinhole).await?;
    let lines = running_lines(router).await?;
    let rows = from_lines(&lines);
    let mut named = rows
        .iter()
        .filter(|row| row.pinhole.as_ref() == Some(&planned));
    let found: &Row = named.next().ok_or(DomainError::ItemAbsent)?;
    let extended = rows
        .iter()
        .filter(|row| row.words.starts_with(&found.words))
        .count();
    if named.next().is_some() || extended > 1 {
        return Err(DomainError::ItemAmbiguous);
    }
    command(router, &lines, &line(&found.words), true)
}

/// The protected request of a pinhole plan: its line read back, with the rows beside it.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a line cannot be given a read-back of its own.
#[inline]
pub fn request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    labelled(operation, "ipv6_pinhole")
}

/// Executes a pinhole plan through the protected workflow, which reads the line back from the
/// running configuration before it audits the change.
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
    changes.apply_cli(request(operation)?).await
}

/// `pinhole` with its interface, when it names one, as the router's own id of the row it is.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no interface of that name, and the
/// read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request.
async fn resolved(router: &RouterCtx, pinhole: &Pinhole) -> Result<Pinhole> {
    let mut found = pinhole.clone();
    if let Some(interface) = &pinhole.interface {
        found.interface = Some(listed::read(router).await?.row(interface)?.id.to_string());
    }
    Ok(found)
}

/// The words of the whole line of a pinhole's words.
fn line(words: &[String]) -> Vec<String> {
    ["ipv6", "static"]
        .into_iter()
        .map(str::to_owned)
        .chain(words.iter().cloned())
        .collect()
}

/// The plan of the line `words`, removing when `removal`, with every other pinhole line read
/// back as still configured.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the line.
fn command(router: &RouterCtx, lines: &Lines, words: &[String], removal: bool) -> Result<ChangeOp> {
    let text = words.join(" ");
    let mut operation = plan(
        router,
        &if removal { format!("no {text}") } else { text },
        Permission::Write,
    )?;
    operation.verify = beside(lines, &["ipv6", "static"], words);
    Ok(operation)
}
