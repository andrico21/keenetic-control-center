//! Booking a KeenDNS name with an access mode or a transfer code, and issuing a transfer
//! code.
//!
//! `ndns book-name <name> <domain> [<access> [ipv6 <access6>] | <transfer-code>]`: a booking
//! names how the router is reached (`auto`, `cloud`, `direct`) or takes over a name another
//! router released with the code it issued. The code is a credential: it is held as a secret
//! from the form to the wire, redacted in every request projection and never read back.
//!
//! Issuing a code runs `ndns get-update`, which the router's own UI uses for "Obtain a
//! transfer code"; what the router answers is not captured, so the code is taken as the first
//! word of at least 16 hexadecimal digits anywhere in the answer (assumed).

use alloc::vec;

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeRequest, CliCommand as ValidatedCli},
};
use kcc_catalog::Risk;
use kcc_rci::RciBody;
use secrecy::SecretString;
use serde_json::{Value, json};

use super::verification;
use crate::{ChangeOp, DomainError, Result, RouterCtx, cli_token, planning::validate};

/// How a booking claims its name.
#[derive(Debug)]
#[non_exhaustive]
pub enum Claim {
    /// How the router is reached: `auto`, `cloud` or `direct`, and the IPv6 mode (`cloud`).
    Access {
        /// The access mode.
        access: String,
        /// The IPv6 access mode, when one is named.
        ipv6: Option<String>,
    },
    /// The transfer code another router issued for the name.
    TransferCode(SecretString),
}

/// The fewest hexadecimal digits of an issued transfer code.
const MIN_ISSUED_DIGITS: usize = 16;

/// The most hexadecimal digits of an issued transfer code, the catalog's own bound.
const MAX_ISSUED_DIGITS: usize = 128;

/// Plans booking `name` under `domain` with `claim`.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]): an access mode it does not list, a code that is not
/// hexadecimal.
#[inline]
pub fn plan_book_with(
    router: &RouterCtx,
    name: &str,
    domain: &str,
    claim: Claim,
) -> Result<ChangeOp> {
    cli_token::validate(name)?;
    cli_token::validate(domain)?;
    let mut body = json!({"name": name, "domain": domain});
    let secret = match claim {
        Claim::Access { access, ipv6 } => {
            cli_token::validate(&access)?;
            if let Some(mode) = &ipv6
                && let Some(fields) = body.as_object_mut()
            {
                cli_token::validate(mode)?;
                drop(fields.insert("access6".to_owned(), json!(mode)));
            }
            if let Some(fields) = body.as_object_mut() {
                drop(fields.insert("access".to_owned(), json!(access)));
            }
            None
        }
        Claim::TransferCode(code) => Some(
            router
                .catalog
                .validate_secret("ndns book-name", "transfer-code", code)
                .map_err(|issues| DomainError::Validation { issues })?,
        ),
    };
    let booking = validate(router, "ndns book-name", &body)?;
    let mut requests = vec![booking];
    requests.extend(secret);
    Ok(ChangeOp::new(
        requests,
        Vec::new(),
        Risk::Write,
        Permission::Write,
        false,
    ))
}

/// The protected request of a booking plan with a claim: the line, with a transfer code
/// bound as a secret slot, and the read-back of the booked name.
///
/// # Errors
///
/// Returns an error when a reply or a plan does not have the expected shape
/// ([`DomainError::InvalidResponse`]) or when a word is not one safe CLI word
/// ([`DomainError::InvalidCliToken`]).
pub(super) fn booking_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    let [booking, rest @ ..] = operation.requests.as_slice() else {
        return Err(DomainError::InvalidResponse);
    };
    let field = |key: &str| {
        booking
            .value()
            .get(key)
            .and_then(Value::as_str)
            .map(cli_token::token)
            .transpose()
    };
    let (name, domain) = (
        field("name")?.ok_or(DomainError::InvalidResponse)?,
        field("domain")?.ok_or(DomainError::InvalidResponse)?,
    );
    let command = match rest {
        [secret] => ValidatedCli::from_template(
            secret.clone(),
            &format!("ndns book-name {name} {domain} {{/transfer-code}}"),
        )
        .map_err(|_error| DomainError::InvalidResponse)?,
        [] => {
            let mut line = format!("ndns book-name {name} {domain}");
            if let Some(access) = field("access")? {
                line.push(' ');
                line.push_str(access);
            }
            if let Some(access6) = field("access6")? {
                line.push_str(" ipv6 ");
                line.push_str(access6);
            }
            ValidatedCli::new(line, booking.clone())?
        }
        _ => return Err(DomainError::InvalidResponse),
    };
    Ok(CliChangeRequest::new(
        vec![command],
        verification::specs(operation)?,
        operation.permission,
        json!({"operation": "keendns"}),
    ))
}

/// A transfer code the router issued, held as a secret.
#[derive(Debug)]
#[non_exhaustive]
pub struct IssuedCode(SecretString);

impl IssuedCode {
    /// The code, for the one place that shows it.
    #[inline]
    #[must_use]
    pub const fn secret(&self) -> &SecretString {
        &self.0
    }
}

/// Asks the router for a transfer code of the booked name (`ndns get-update`).
///
/// It runs through the change workflow: the command is validated against the catalog, the
/// permission is checked and the attempt is audited, with no word of the answer.
///
/// The code is never stored, logged or audited by kcc: the caller shows it once.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog lacks the command,
/// [`DomainError::Workflow`] when the workflow refuses or the router rejects it, and
/// [`DomainError::InvalidResponse`] when its answer holds no code.
// NOT cancel-safe: dropped after the request is sent, the router has issued a code the caller
// never saw; nothing else changes.
#[inline]
pub async fn issue_transfer_code(
    changes: &mut ChangeSet,
    router: &RouterCtx,
) -> Result<IssuedCode> {
    let validated = validate(router, "ndns get-update", &json!({}))?;
    let request = CliChangeRequest::terminal(
        vec![ValidatedCli::new("ndns get-update".to_owned(), validated)?],
        Permission::Write,
        json!({"operation": "ndns get-update"}),
    );
    let result = changes
        .apply_cli(request)
        .await
        .map_err(DomainError::Workflow)?;
    result
        .responses
        .iter()
        .find_map(|body| match body {
            RciBody::Json(response) => find_code(&response.value),
            RciBody::Text(text) => code_in(text),
            _ => None,
        })
        .map(|code| IssuedCode(SecretString::from(code)))
        .ok_or(DomainError::InvalidResponse)
}

/// The first text of at least [`MIN_ISSUED_DIGITS`] hexadecimal digits in `value`.
fn find_code(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => code_in(text),
        Value::Array(items) => items.iter().find_map(find_code),
        Value::Object(members) => members.values().find_map(find_code),
        Value::Null | Value::Bool(_) | Value::Number(_) => None,
    }
}

/// The first word of `text` that is at least [`MIN_ISSUED_DIGITS`] hexadecimal digits.
fn code_in(text: &str) -> Option<String> {
    text.split(|character: char| !character.is_ascii_alphanumeric())
        .find(|word| {
            (MIN_ISSUED_DIGITS..=MAX_ISSUED_DIGITS).contains(&word.len())
                && word.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        .map(str::to_owned)
}
