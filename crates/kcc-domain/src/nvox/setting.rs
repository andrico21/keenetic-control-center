//! Setting one option of the telephony node, returning it to its default, and switching it.
//!
//! Every value is bounded and spelled here, in the domain, before a request is built: the Web, the
//! CLI and MCP share the rule. The router's catalog validates the request, a keyword is spelled as
//! the catalog spells it (the catalog matches keywords in any letter case, the router prints one),
//! and the line is read back from the running configuration by its own words with the lines of its
//! item beside it. An option of an item (a SIP line, a phone port, a handset) names an item the
//! router lists, with its exact spelling, and the line, the check and the neighbours use the id of
//! that row.

use kcc_catalog::ValidationIssue;
use secrecy::SecretString;
use serde_json::{Value, json};

use super::{
    configured::{self, Configuration, Held, Item},
    line::{self, Reading},
    spec::{Spec, find},
};
use crate::{ChangeOp, DomainError, Result, RouterCtx};

pub(in crate::nvox) mod secret;
mod values;

use self::values::build;

/// What to do with an option.
#[derive(Debug)]
#[non_exhaustive]
pub enum Change {
    /// Set the option to these values, one for each argument that takes one; none switches a
    /// switch on.
    Set(Vec<String>),
    /// Set a credential.
    SetSecret(SecretString),
    /// Return the option to its default: switch a switch off, or take every row of a list option
    /// away.
    Reset,
}

/// The item of `spec`'s scope the router lists as `typed`, with its exact spelling.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for an item the scope does not take or lacks, and
/// [`DomainError::ItemAbsent`] when the router does not list it.
fn resolve<'config>(
    configuration: &'config Configuration,
    spec: &Spec,
    typed: Option<&str>,
) -> Result<Option<&'config Item>> {
    match (spec.scope.is_item(), typed) {
        (false, None) => Ok(None),
        (false, Some(_)) | (true, None) => Err(line::invalid("item")),
        (true, Some(id)) => configuration
            .item(spec.scope, id)
            .map(Some)
            .ok_or(DomainError::ItemAbsent),
    }
}

/// The words every line of the item the option belongs to begins with: the item's own words, or
/// the option's family below `nvox` for an option of no item.
fn family(spec: &Spec, head: &[String]) -> Vec<String> {
    if spec.scope == super::scope::Scope::Station {
        head.iter()
            .cloned()
            .chain(spec.words.first().map(|word| (*word).to_owned()))
            .collect()
    } else {
        head.to_vec()
    }
}

/// The reading of the line whose words are `words`: its family and how many of its leading words
/// name what it sets (`rows` takes the first value as the row's name).
fn reading<'words>(
    family: &'words [&'words str],
    words: &'words [String],
    spec: &Spec,
    head: usize,
) -> Reading<'words> {
    Reading {
        family,
        words,
        identity: head
            .saturating_add(spec.words.len())
            .saturating_add(usize::from(spec.many)),
    }
}

/// Plans `change` of the option `key`, for the item `item` when its scope names one.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for an unknown option, a value out of its bounds, a
/// command the router's catalog lacks or a switch the catalog gives no `no` form (it could be set
/// and never unset); [`DomainError::ItemAbsent`] for an item the router does not list and for a
/// reset of an option that is not set; [`DomainError::ItemExists`] for a set to the value the
/// option already has; and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
pub(super) async fn plan(
    router: &RouterCtx,
    key: &str,
    item: Option<&str>,
    change: &Change,
) -> Result<ChangeOp> {
    let spec = find(key).ok_or_else(|| line::invalid("key"))?;
    let path = spec.path();
    let command = router
        .catalog
        .lookup(&path)
        .ok_or_else(|| line::unknown(&path))?;
    match change {
        Change::SetSecret(_) if !spec.is_secret() => return Err(line::invalid("value")),
        Change::Set(_) if spec.is_secret() => return Err(line::invalid("value")),
        Change::Set(_) | Change::SetSecret(_) | Change::Reset => {}
    }
    if (matches!(change, Change::Reset) || spec.is_switch()) && !command.prefix_no {
        return Err(DomainError::Validation {
            issues: vec![ValidationIssue::NoPrefixUnsupported],
        });
    }
    let configuration = configured::read(router).await?;
    let row = resolve(&configuration, spec, item)?;
    let current = configuration.held(spec, row);
    let head = spec.scope.head(row.map(|found| found.id.as_str()));
    let family_words = family(spec, &head);
    let family: Vec<&str> = family_words.iter().map(String::as_str).collect();
    match change {
        Change::Reset => reset(router, (spec, &family), &head, current).await,
        Change::Set(values) => set(router, spec, (&family, &head), (current, values)).await,
        Change::SetSecret(secret) => set_secret(router, spec, (&family, &head), secret).await,
    }
}

/// The plan of the return of `spec` to its default.
///
/// # Errors
///
/// As [`plan`].
// NOT cancel-safe: see [`plan`].
async fn reset(
    router: &RouterCtx,
    (spec, family): (&Spec, &[&str]),
    head: &[String],
    current: Option<&Held>,
) -> Result<ChangeOp> {
    if matches!(current, None | Some(Held::Flag(false))) {
        return Err(DomainError::ItemAbsent);
    }
    let words: Vec<String> = head
        .iter()
        .cloned()
        .chain(spec.words.iter().map(|word| (*word).to_owned()))
        .collect();
    let operation = line::command(
        router,
        (&spec.path(), &json!({"no": true})),
        format!("no {}", words.join(" ")),
        true,
    )?;
    let reading = Reading {
        family,
        words: &words,
        identity: words.len(),
    };
    line::read_back(router, operation, reading, true).await
}

/// The line that sets `spec` to `values` below `head`: its plan (without a read-back), its words as
/// the running configuration prints them and the values it carries.
///
/// # Errors
///
/// As [`build`], and [`DomainError::Validation`] when the catalog refuses the request.
pub(super) fn plain_line(
    router: &RouterCtx,
    spec: &Spec,
    head: &[String],
    values: &[String],
) -> Result<(ChangeOp, Vec<String>, Vec<String>)> {
    let path = spec.path();
    let command = router
        .catalog
        .lookup(&path)
        .ok_or_else(|| line::unknown(&path))?;
    let built = build(spec, command, values)?;
    let lead = || {
        head.iter()
            .cloned()
            .chain(spec.words.iter().map(|word| (*word).to_owned()))
    };
    let words: Vec<String> = lead().chain(built.shown.iter().cloned()).collect();
    let sent: Vec<String> = lead().chain(built.sent).collect();
    let operation = line::command(
        router,
        (&path, &Value::Object(built.body)),
        sent.join(" "),
        false,
    )?;
    Ok((operation, words, built.values))
}

/// The plan of setting `spec` to `values`.
///
/// # Errors
///
/// As [`plan`].
// NOT cancel-safe: see [`plan`].
async fn set(
    router: &RouterCtx,
    spec: &Spec,
    (family, head): (&[&str], &[String]),
    (current, values): (Option<&Held>, &[String]),
) -> Result<ChangeOp> {
    let (operation, words, carried) = plain_line(router, spec, head, values)?;
    let unchanged = match current {
        Some(Held::Flag(on)) => spec.is_switch() && *on,
        Some(Held::Values(existing)) => *existing == carried,
        Some(Held::Rows(rows)) => rows.contains(&carried),
        None => false,
    };
    if unchanged {
        return Err(DomainError::ItemExists);
    }
    let reading = reading(family, &words, spec, head.len());
    line::read_back(router, operation, reading, false).await
}

/// The plan of setting the credential of `spec`, read back by its replacement.
///
/// # Errors
///
/// As [`plan`] and [`secret_line`].
// NOT cancel-safe: see [`plan`].
async fn set_secret(
    router: &RouterCtx,
    spec: &Spec,
    (family, head): (&[&str], &[String]),
    secret: &SecretString,
) -> Result<ChangeOp> {
    let (operation, words) = secret::secret_line(router, spec, head, secret)?;
    let reading = reading(family, &words, spec, head.len());
    line::read_back_secret(router, operation, reading).await
}
