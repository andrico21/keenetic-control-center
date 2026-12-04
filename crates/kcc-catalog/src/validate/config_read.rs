//! Raw reads of a configuration subtree: `show rc <path>` and `show sc <path>`.
//!
//! The router answers these two over RCI only, and its `help` does not list them, so the
//! catalog has no command for them. The words below them are a configuration path of the
//! catalog (a setting, or a namespace that holds one): never an action, a show or a `no`
//! form. The request is a read whatever it names, and its body carries subtree nodes and
//! the instance selector the router's reads take, nothing that sets a value.

use serde_json::Value;

use super::{HttpMethod, ValidationIssue, join_field, suggest::nearest};
use crate::{Catalog, Command, CommandKind, CommandSource, Risk, ValidatedRequest};

/// The members of a read body that select one instance of a collection.
const SELECTORS: [&str; 2] = ["name", "mac"];

/// Whether `word` is the verb of a configuration read below `show`.
pub(crate) fn is_verb(word: &str) -> bool {
    matches!(word, "rc" | "sc")
}

/// The words below `show rc` or `show sc`, or `None` when `path` is not one of them.
pub(crate) fn tail(path: &str) -> Option<Vec<&str>> {
    let mut words = path.split_whitespace();
    (words.next() == Some("show") && words.next().is_some_and(is_verb))
        .then(|| path.split_whitespace().skip(2).collect())
}

/// Whether `command` keeps configuration.
///
/// A manual command is configuration when it is a setting; the catalog types `erase` and
/// `system reboot` as settings too, and their class says what they do. A command only the
/// router lists has no manual kind (its kind is a guess: a show, else an action), so every
/// one that is not a show is taken, short of a destructive class. Nothing is executed
/// either way: the request is a `show rc` read of the tree.
fn keeps_configuration(catalog: &Catalog, command: &Command) -> bool {
    let kept = match command.source {
        CommandSource::Manual => command.kind == CommandKind::Setting,
        CommandSource::Router => {
            command.kind != CommandKind::Show && !command.path.starts_with("show ")
        }
    };
    kept && catalog.risk(&command.path) != Some(Risk::Destructive)
}

/// Whether `path` is a configuration command of this view or a namespace that holds one.
fn is_configuration(catalog: &Catalog, path: &str) -> bool {
    let below = format!("{path} ");
    catalog.commands().any(|command| {
        (command.path == path || command.path.starts_with(&below))
            && keeps_configuration(catalog, command)
    })
}

/// Joins a configuration path and one more word.
fn extend(path: &str, word: &str) -> String {
    if path.is_empty() {
        word.to_owned()
    } else {
        format!("{path} {word}")
    }
}

/// Validates the body of a read of the subtree `path` (empty for the root of the tree).
fn tree(
    catalog: &Catalog,
    path: &str,
    value: &Value,
    field: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    let Some(object) = value.as_object() else {
        issues.push(ValidationIssue::ExpectedObject {
            field: field.to_owned(),
        });
        return;
    };
    let command = catalog.lookup(path);
    for (key, child) in object {
        let nested_field = join_field(field, key);
        let selector = command
            .and_then(|entry| entry.arguments.get(key))
            .filter(|_| SELECTORS.contains(&key.as_str()));
        let below = extend(path, key);
        if let Some(argument) = selector {
            if !super::valid_argument(argument, child) {
                issues.push(ValidationIssue::InvalidValue {
                    field: nested_field,
                });
            }
        } else if key == "no" {
            issues.push(ValidationIssue::NoPrefixUnsupported);
        } else if is_configuration(catalog, &below) {
            tree(catalog, &below, child, &nested_field, issues);
        } else {
            issues.push(ValidationIssue::UnknownField {
                field: nested_field,
                suggestion: nearest(key, &siblings(catalog, path)),
            });
        }
    }
}

/// The words a read of the subtree `path` may name next.
fn siblings<'catalog>(catalog: &'catalog Catalog, path: &str) -> Vec<&'catalog str> {
    let prefix = if path.is_empty() {
        String::new()
    } else {
        format!("{path} ")
    };
    let mut words = catalog
        .commands()
        .filter(|command| keeps_configuration(catalog, command))
        .filter_map(|command| command.path.strip_prefix(&prefix))
        .filter_map(|rest| rest.split_whitespace().next())
        .collect::<Vec<_>>();
    words.sort_unstable();
    words.dedup();
    words
}

/// Validates the `rc` or `sc` member of a root `show` object: a non-empty subtree request.
pub(crate) fn validate_member(
    catalog: &Catalog,
    value: &Value,
    field: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    if value.as_object().is_some_and(serde_json::Map::is_empty) {
        issues.push(ValidationIssue::InvalidValue {
            field: field.to_owned(),
        });
    } else {
        tree(catalog, "", value, field, issues);
    }
}

/// Validates a read addressed by its path words (`show rc ip http`) with its body.
///
/// # Errors
///
/// Returns every validation issue found; the request is never sent then.
pub(crate) fn validate_path(
    catalog: &Catalog,
    path: &str,
    words: &[&str],
    method: HttpMethod,
    value: &Value,
) -> Result<ValidatedRequest, Vec<ValidationIssue>> {
    let mut issues = Vec::new();
    if !matches!(method, HttpMethod::Get | HttpMethod::Post) {
        issues.push(ValidationIssue::MethodNotAllowed { method });
    }
    let below = words.join(" ");
    if words.is_empty() || !is_configuration(catalog, &below) {
        issues.push(ValidationIssue::UnknownPath {
            path: path.to_owned(),
        });
    } else {
        tree(catalog, &below, value, "", &mut issues);
    }
    if issues.is_empty() {
        let normal = path.split_whitespace().collect::<Vec<_>>().join(" ");
        Ok(ValidatedRequest::capture(
            catalog,
            &normal,
            method,
            value.clone(),
            false,
        ))
    } else {
        Err(issues)
    }
}
