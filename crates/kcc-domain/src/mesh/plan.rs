//! The plan of an ordinary mesh action and the quoting of its arguments.

use alloc::vec;

use kcc_app::{permissions::Permission, workflow::VerificationSpec};
use kcc_catalog::Risk;
use serde_json::{Value, json};

use crate::{ChangeOp, DomainError, Result, RouterCtx, cli_token, planning::validate};

/// Validates an ordinary mesh action.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`DomainError::Validation`]), or when a reply or a plan does not have the expected
/// shape ([`DomainError::InvalidResponse`]).
pub(super) fn plan(router: &RouterCtx, path: &str, body: &Value) -> Result<ChangeOp> {
    let validated = validate(router, path, body)?;
    Ok(ChangeOp::new(
        vec![validated],
        if path == "mws acquire" {
            let candidate = body.get("candidate").ok_or(DomainError::InvalidResponse)?;
            // The raw rows name the member `cid` on 5.1.10 and `id` on the shape read
            // before it. That the acquired member's `cid` equals the candidate is assumed:
            // the capture holds no acquisition.
            vec![VerificationSpec::collection_any(
                vec!["show".to_owned(), "mws".to_owned(), "member".to_owned()],
                String::new(),
                vec![json!({"cid": candidate}), json!({"id": candidate})],
            )]
        } else {
            Vec::new()
        },
        Risk::Write,
        Permission::Write,
        false,
    ))
}

/// Quotes one string field for the CLI parser.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when a reply or a plan does not have the
/// expected shape ([`DomainError::InvalidResponse`]).
pub(super) fn quoted(value: &Value, field: &str) -> Result<String> {
    let text = value
        .get(field)
        .and_then(Value::as_str)
        .ok_or(DomainError::InvalidResponse)?;
    cli_token::quoted(text)
}
