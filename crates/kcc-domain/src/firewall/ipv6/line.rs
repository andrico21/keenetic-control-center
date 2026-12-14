//! The pieces every IPv6 change is built of: the catalog-validated command and the rows beside
//! it that must stay.

use kcc_app::{
    permissions::Permission,
    workflow::{CliCommand, VerificationSpec},
};
use kcc_catalog::Risk;
use serde_json::Value;

use crate::{
    ChangeOp, Result, RouterCtx,
    ntce::line::NEIGHBOURS,
    planning::validate,
    system::setting::{Lines, neighbours, present},
};

/// The plan of the one command `line`, whose request is `path` with `body`, needing `Write`
/// at `risk`, with the configured lines of `family` that `line` does not name read back as
/// still configured.
///
/// A line that is indexed by position (`rule <number> ...`) is not a neighbour: a removal
/// renumbers it, so it is not expected to stay as it is.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] when the catalog refuses the request and
/// [`crate::DomainError::Workflow`] when the line does not render it.
pub(super) fn command(
    router: &RouterCtx,
    (path, body): (&str, &Value),
    line: &[String],
    (lines, family, risk): (&Lines, &[&str], Risk),
) -> Result<ChangeOp> {
    let removal = body.get("no") == Some(&Value::Bool(true));
    let validated = validate(router, path, body)?;
    let text = line.join(" ");
    let mut operation = ChangeOp::new(
        Vec::new(),
        Vec::new(),
        risk,
        Permission::Write,
        validated.persists_immediately,
    );
    operation.push(CliCommand::new(
        if removal { format!("no {text}") } else { text },
        validated,
    )?);
    operation.verify = beside(lines, family, line);
    Ok(operation)
}

/// The expectations that every other line of `family` stays configured: the first
/// [`NEIGHBOURS`] of them.
pub(crate) fn beside(lines: &Lines, family: &[&str], own: &[String]) -> Vec<VerificationSpec> {
    neighbours(lines, family, own)
        .iter()
        .filter(|line| line.get(family.len()).is_none_or(|word| word != "rule"))
        .take(NEIGHBOURS)
        .map(|line| present(line, true))
        .collect()
}
