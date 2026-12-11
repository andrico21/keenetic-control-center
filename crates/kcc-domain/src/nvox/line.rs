//! The lines of the `nvox` changes: the refusals before anything is sent, the read-back around a
//! line and the request that sends a plan.

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand},
};
use kcc_catalog::ValidationIssue;
use serde_json::{Value, json};

use crate::{
    ChangeOp, DomainError, Result, RouterCtx,
    ntce::line::{NEIGHBOURS, around},
    planning::validate,
    system::setting::{Lines, neighbours, present, running_lines},
    verification::{self, config_spec},
};

/// The refusal of the member `field` before anything is sent.
pub(super) fn invalid(field: &str) -> DomainError {
    DomainError::Validation {
        issues: vec![ValidationIssue::InvalidValue {
            field: field.to_owned(),
        }],
    }
}

/// The refusal of a command the router's catalog lacks.
pub(super) fn unknown(path: &str) -> DomainError {
    DomainError::Validation {
        issues: vec![ValidationIssue::UnknownPath {
            path: path.to_owned(),
        }],
    }
}

/// The plan of the one command `line`, whose request is `path` with `body`, at the risk of the
/// request (a removal takes the risk of the command it removes), needing `permission`.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the request and
/// [`DomainError::Workflow`] when the line does not render it.
pub(super) fn command(
    router: &RouterCtx,
    (path, body): (&str, &Value),
    line: String,
    removal: bool,
) -> Result<ChangeOp> {
    let validated = validate(router, path, body)?;
    // The catalog classes every `no` line Destructive: returning an option to its default is the
    // removal of what its add set, class Write like the add.
    let risk = if removal {
        router
            .catalog
            .risk(path)
            .map_or(validated.risk, |own| own.min(validated.risk))
    } else {
        validated.risk
    };
    let mut operation = ChangeOp::new(
        Vec::new(),
        Vec::new(),
        risk,
        Permission::Write,
        validated.persists_immediately,
    );
    operation.push(CliCommand::new(line, validated)?);
    Ok(operation)
}

/// The words that begin every configured line of an item, the number of leading words of a
/// planned line that name what it sets, and the line's own words (without `no`).
#[derive(Clone, Copy, Debug)]
pub(super) struct Reading<'words> {
    /// The words every line of the item begins with.
    pub family: &'words [&'words str],
    /// The planned line's words, without `no`.
    pub words: &'words [String],
    /// How many leading words of the line name what it sets.
    pub identity: usize,
}

/// `operation` with its own line read back, and the lines beside it.
///
/// The line's words must be configured (or gone, for a removal), every other configured line that the set replaces must be
/// gone, and the other lines of the family must still be configured.
///
/// # Errors
///
/// Returns the read's errors ([`DomainError::Rci`]) and [`DomainError::InvalidResponse`] when a
/// planned line cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single download; cancellation changes nothing on the router.
pub(super) async fn read_back(
    router: &RouterCtx,
    operation: ChangeOp,
    reading: Reading<'_>,
    removal: bool,
) -> Result<ChangeOp> {
    let own = config_spec(
        reading.words.iter().map(|word| json!(word)).collect(),
        reading.identity,
        !removal,
    );
    let mut planned = around(router, operation, reading.family, reading.identity).await?;
    planned.verify.insert(0, own);
    Ok(planned)
}

/// `operation`, which sets a credential, with the lines beside its line read back.
///
/// The line's own check is the credential's replacement, which the caller added; every other line of the family
/// must still be configured.
///
/// # Errors
///
/// Returns the read's errors ([`DomainError::Rci`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single download; cancellation changes nothing on the router.
pub(super) async fn read_back_secret(
    router: &RouterCtx,
    mut operation: ChangeOp,
    reading: Reading<'_>,
) -> Result<ChangeOp> {
    let lines: Lines = running_lines(router).await?;
    let own = reading.words.get(..reading.identity).unwrap_or_default();
    operation.verify.extend(
        neighbours(&lines, reading.family, own)
            .iter()
            .take(NEIGHBOURS)
            .map(|line| present(line, true)),
    );
    Ok(operation)
}

/// The protected request that sends the plan `operation`: its lines, each read back.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a line cannot be given a read-back of its own.
#[inline]
pub(super) fn request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    verification::complete(CliChangeRequest::new(
        operation.commands.clone(),
        operation.verify.clone(),
        operation.permission,
        json!({"operation": "nvox"}),
    ))
}
