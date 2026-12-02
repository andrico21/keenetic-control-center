//! Catalog validation and protected workflow conversion for DNS changes.

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand as ValidatedCli},
};
use kcc_catalog::Risk;
use serde_json::json;

use super::{DnsChange, body, entries, render};
use crate::{ChangeOp, Result, RouterCtx, planning::validate, verification};

/// Validates a typed DNS change against the selected router catalog.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`crate::DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`crate::DomainError::Validation`]).
pub(super) fn plan(router: &RouterCtx, change: &DnsChange) -> Result<ChangeOp> {
    let (path, input) = body::catalog_input(change);
    let validated = validate(router, path, &input)?;
    let line = match entries::line(change)? {
        Some(line) => line,
        None => render::validated(&validated)?,
    };
    let command = ValidatedCli::new(line, validated)?;
    let mut operation = ChangeOp::new(
        Vec::new(),
        entries::verify(change),
        Risk::Write,
        Permission::Write,
        false,
    );
    operation.push(command);
    Ok(operation)
}

/// Converts validated DNS operations to protected CLI workflow input: the planned
/// commands, or a line rendered from each request of a plan built from requests alone.
///
/// # Errors
///
/// Returns [`crate::DomainError::InvalidCliToken`] when a field of a plan built from requests alone is
/// not one safe CLI word, [`crate::DomainError::InvalidResponse`] when such a request is not a DNS
/// command, lacks a field, or when a command cannot be given a read-back of its own (a
/// secret-bearing command, or a line that is not exactly one configuration row), and
/// [`crate::DomainError::Workflow`] when a rendered line does not match its request.
pub(super) fn request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    let commands = if operation.commands.is_empty() {
        operation
            .requests
            .iter()
            .map(|validated| {
                Ok(ValidatedCli::new(
                    render::validated(validated)?,
                    validated.clone(),
                )?)
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        operation.commands.clone()
    };
    verification::complete(CliChangeRequest::new(
        commands,
        operation.verify.clone(),
        operation.permission,
        json!({"domain":"dns"}),
    ))
}
