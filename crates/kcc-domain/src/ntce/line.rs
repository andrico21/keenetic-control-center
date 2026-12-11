//! The CLI lines of the `ntce` changes and the request that sends a plan.
//!
//! Every line is validated against the router's catalog before anything is sent, and each is
//! read back from the running configuration by its own words, with the lines of the family
//! the plan must leave configured beside them.

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand},
};
use kcc_catalog::ValidationIssue;
use kcc_config::config_text::{Token, flatten, parse};
use serde_json::{Value, json};

use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token, planning::validate, system::setting,
    verification,
};

/// The refusal of the member `field` before anything is sent.
pub(crate) fn invalid(field: &str) -> DomainError {
    DomainError::Validation {
        issues: vec![ValidationIssue::InvalidValue {
            field: field.to_owned(),
        }],
    }
}

/// The longest profile name kcc writes, in characters.
const NAME_CHARS: usize = 64;

/// `name` as the one plain CLI word a profile, application or group is named by.
///
/// The catalog validates a CLI line word by word and takes no quoted word, so a name is one
/// unquoted token: no white space, quote, `;`, `|` or control character, and at most
/// [`NAME_CHARS`] characters. A hostile value is refused here, before any line is built.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] for a name that is not one such token.
pub(crate) fn name(name: &str) -> Result<&str> {
    if name.chars().count() > NAME_CHARS {
        return Err(DomainError::InvalidCliToken);
    }
    cli_token::token(name)
}

/// The plan of the CLI `line`: one catalog-validated command at the risk of its class.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog lacks the command or refuses its words.
pub(crate) fn one(router: &RouterCtx, line: &str) -> Result<ChangeOp> {
    setting::plan(router, line, Permission::Write)
}

/// The plan of the line `line` of the catalog command `path`, whose request body is `body`:
/// for a line that carries free text, which the CLI grammar of the catalog does not take.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog refuses the request and
/// [`DomainError::Workflow`] when the line does not render it.
pub(crate) fn bound(
    router: &RouterCtx,
    path: &str,
    body: &Value,
    line: String,
) -> Result<ChangeOp> {
    let validated = validate(router, path, body)?;
    let mut operation = ChangeOp::new(
        Vec::new(),
        Vec::new(),
        kcc_catalog::Risk::Write,
        Permission::Write,
        false,
    );
    operation.push(CliCommand::new(line, validated)?);
    Ok(operation)
}

/// The words of the planned CLI `text` as the running configuration prints them: a quoted word
/// is one word without its quotes, so a description compares equal to its configured row.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when `text` is not one CLI line.
fn unquoted_words(text: &str) -> Result<Vec<String>> {
    let lines = flatten(&parse(text).map_err(|_error| DomainError::InvalidResponse)?);
    let [only] = lines.as_slice() else {
        return Err(DomainError::InvalidResponse);
    };
    Ok(only
        .tokens
        .iter()
        .filter_map(|token| match token {
            Token::Word(word) => Some(word.clone()),
            Token::Ns3(_) | _ => None,
        })
        .collect())
}

/// The most neighbour lines a plan reads back: every text read-back downloads the whole
/// configuration, so a family of hundreds of rows is sampled in its configured order.
pub(crate) const NEIGHBOURS: usize = 8;

/// `operation` with the rows beside its lines read back too.
///
/// The first `identity` words of a planned line name the item it changes. Every configured
/// line of the family that names another item must still be configured (the first
/// [`NEIGHBOURS`] of them), and when the plan sets a line, every other configured line of the
/// same item must be gone: a router that acknowledged the line and kept the old row, or took
/// a neighbour with the change, fails the read-back.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a planned line cannot be read and the
/// read's errors ([`DomainError::Rci`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single download; cancellation changes nothing on the router.
pub(crate) async fn around(
    router: &RouterCtx,
    mut operation: ChangeOp,
    family: &[&str],
    identity: usize,
) -> Result<ChangeOp> {
    let mut planned: Vec<(Vec<String>, bool)> = Vec::new();
    for command in &operation.commands {
        let text = command
            .expose_for_send()
            .map_err(|_error| DomainError::InvalidResponse)?;
        let (positive, set) = text
            .strip_prefix("no ")
            .map_or((text.as_str(), true), |rest| (rest, false));
        planned.push((unquoted_words(positive)?, set));
    }
    let lines = setting::running_lines(router).await?;
    let mut kept = Vec::new();
    for configured in setting::starting(&lines, family) {
        let own = planned.iter().any(|(words, _set)| {
            words
                .get(..identity)
                .is_some_and(|name| configured.starts_with(name))
        });
        if own {
            let stale = planned.iter().any(|(_words, set)| *set)
                && !planned.iter().any(|(words, _set)| words == configured);
            if stale {
                operation.verify.push(setting::present(configured, false));
            }
        } else if kept.len() < NEIGHBOURS {
            kept.push(setting::present(configured, true));
        } else {
            tracing::trace!("neighbour sample is full");
        }
    }
    operation.verify.extend(kept);
    Ok(operation)
}

/// The protected request of an `ntce` plan: each line read back, with the expectations the
/// plan added beside them.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a line cannot be given a read-back of its
/// own.
pub(super) fn request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    labelled(operation, "ntce")
}

/// The protected request of a plan whose lines are CLI lines: each line read back, with the
/// expectations the plan added beside them; `label` names the family in the audit entry.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a line cannot be given a read-back of its
/// own.
pub(crate) fn labelled(operation: &ChangeOp, label: &str) -> Result<CliChangeRequest> {
    let mut request = verification::complete(CliChangeRequest::new(
        operation.commands.clone(),
        Vec::new(),
        operation.permission,
        json!({"operation": label}),
    ))?;
    request.verify.extend(operation.verify.clone());
    Ok(request)
}
