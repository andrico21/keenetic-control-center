//! One-line settings: the CLI line, its catalog validation and its read-back.
//!
//! Every system option (caption, CDN, zRAM, accelerator, conntrack limits, indicators,
//! buttons, USB) is one parser line. The line is validated against the router's catalog
//! before anything is sent, and read back from the running configuration by the line's own
//! words, so a setting is only ever proven by the row that was written.

use alloc::vec;

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand as ValidatedCli, PresencePredicate, VerificationSpec},
};
use kcc_catalog::{RawAuthorization, ValidationIssue};
use serde_json::{Value, json};

use crate::{
    ChangeOp, DomainError, Result, RouterCtx, interfaces::membership::configuration_lines,
    verification,
};

/// The words of each line of the running configuration, context words included.
pub(crate) type Lines = Vec<Vec<String>>;

/// Reads the running configuration's lines.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(crate) async fn running_lines(router: &RouterCtx) -> Result<Lines> {
    configuration_lines(router).await
}

/// The configured lines that begin with `prefix`, whole.
pub(crate) fn starting<'lines>(
    lines: &'lines Lines,
    prefix: &[&str],
) -> impl Iterator<Item = &'lines Vec<String>> {
    lines.iter().filter(move |line| {
        line.len() >= prefix.len()
            && line
                .iter()
                .zip(prefix)
                .all(|(word, expected)| word == expected)
    })
}

/// Plans the CLI `line` as one validated command needing `permission`.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the router's catalog lacks the command or
/// refuses its words (an unknown keyword, a value of the wrong type, a `no` form the command
/// lacks): nothing is sent for a line outside the catalog, whatever the raw escape.
pub(crate) fn plan(router: &RouterCtx, line: &str, permission: Permission) -> Result<ChangeOp> {
    let validated = router
        .catalog
        .validate_cli(line, RawAuthorization::default())
        .map_err(|issues| DomainError::Validation { issues })?;
    if validated.unvalidated {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::UnknownPath {
                path: line
                    .split_whitespace()
                    .take(3)
                    .collect::<Vec<_>>()
                    .join(" "),
            }],
        });
    }
    // The catalog classes every `no` form Destructive; returning one option to its default is
    // class Write, like removing a route or a DNS server, so a removal takes the risk of the
    // command it removes and the permission of its add.
    let risk = if line.starts_with("no ") {
        router
            .catalog
            .risk(&validated.path)
            .map_or(validated.risk, |own| own.min(validated.risk))
    } else {
        validated.risk
    };
    let mut operation = ChangeOp::new(
        Vec::new(),
        Vec::new(),
        risk,
        permission,
        validated.persists_immediately,
    );
    operation.push(ValidatedCli::new(line.to_owned(), validated)?);
    Ok(operation)
}

/// Plans the CLI `line` of a setting that needs `Write`, with the read-back of its own line.
///
/// # Errors
///
/// As [`plan`] and [`checked`].
pub(crate) fn plan_checked(router: &RouterCtx, line: &str) -> Result<ChangeOp> {
    let operation = plan(router, line, Permission::Write)?;
    checked(operation, &[])
}

/// The configured lines of `family` that do not begin with `own`: the neighbours a change
/// of the line `own` must leave configured.
pub(crate) fn neighbours(lines: &Lines, family: &[&str], own: &[String]) -> Vec<Vec<String>> {
    starting(lines, family)
        .filter(|line| !line.starts_with(own))
        .cloned()
        .collect()
}

/// `operation` with the read-back of every other line of its family.
///
/// The setting's line replaces the line beginning `own` within `family`; a router that took
/// a neighbour with the change fails the check of that neighbour.
///
/// # Errors
///
/// As [`running_lines`] and [`checked`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
pub(crate) async fn beside(
    router: &RouterCtx,
    operation: ChangeOp,
    (family, own): (&[&str], &[String]),
) -> Result<ChangeOp> {
    let lines = running_lines(router).await?;
    checked(operation, &neighbours(&lines, family, own))
}

/// Plans the CLI `line` of a setting that needs `Write`, as [`beside`] reads it back.
///
/// # Errors
///
/// As [`plan`] and [`beside`].
// NOT cancel-safe: see `beside`.
pub(crate) async fn plan_beside(
    router: &RouterCtx,
    line: &str,
    scope: (&[&str], &[String]),
) -> Result<ChangeOp> {
    beside(router, plan(router, line, Permission::Write)?, scope).await
}

/// `operation` with the read-back of its own line, plus one expectation per line of `kept`
/// that must still be configured afterwards: the neighbours the change must not touch.
///
/// # Errors
///
/// Returns an error when the line cannot be given its running-configuration check
/// ([`DomainError::InvalidResponse`], [`DomainError::Workflow`]).
pub(crate) fn checked(operation: ChangeOp, kept: &[Vec<String>]) -> Result<ChangeOp> {
    let request = CliChangeRequest::new(
        operation.commands.clone(),
        Vec::new(),
        operation.permission,
        json!({}),
    );
    let mut verify = verification::complete(request)?.verify;
    verify.extend(kept.iter().map(|words| present(words, true)));
    Ok(ChangeOp {
        verify,
        ..operation
    })
}

/// `operation` whose only read-back is that no configured line begins with `words`: the
/// return of a setting to the router's default, whatever way the router spells the default.
pub(crate) fn without(operation: ChangeOp, words: &[String], kept: &[Vec<String>]) -> ChangeOp {
    let mut verify = vec![present(words, false)];
    verify.extend(kept.iter().map(|line| present(line, true)));
    ChangeOp {
        verify,
        ..operation
    }
}

/// The expectation that the running configuration has (or lacks) a line beginning with `words`.
pub(crate) fn present(words: &[String], wanted: bool) -> VerificationSpec {
    let mut spec = VerificationSpec::presence(
        Vec::new(),
        words.join(" "),
        if wanted {
            PresencePredicate::ConfigCommand
        } else {
            PresencePredicate::ConfigCommandAbsent
        },
    );
    spec.expected = Value::Array(words.iter().map(|word| json!(word)).collect());
    spec
}

/// The protected request that sends the line of `operation`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the plan holds no command.
#[inline]
pub fn request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    let path = operation
        .requests
        .first()
        .map(|validated| validated.path.clone())
        .ok_or(DomainError::InvalidResponse)?;
    Ok(CliChangeRequest::new(
        operation.commands.clone(),
        operation.verify.clone(),
        operation.permission,
        json!({"operation": path}),
    ))
}

/// A refusal of the value `field`, for a typed value outside its bound.
pub(crate) fn invalid(field: &str) -> DomainError {
    DomainError::Validation {
        issues: vec![ValidationIssue::InvalidValue {
            field: field.to_owned(),
        }],
    }
}

/// Words of a line as owned strings.
pub(crate) fn words(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_owned()).collect()
}
