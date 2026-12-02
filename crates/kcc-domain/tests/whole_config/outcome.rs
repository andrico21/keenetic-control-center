//! The value-free outcome class of one replayed write operation.

use alloc::collections::BTreeSet;
use core::fmt;
use std::sync::OnceLock;

use kcc_app::workflow::WorkflowError;
use kcc_domain::DomainError;
use kcc_rci::{DecodeDetail, RciError};
use kcc_testkit::capture::replay::Replay;
use serde_json::Value;

/// What one replayed operation did.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Outcome {
    /// Sent and verified by its read-back.
    Verified,
    /// Refused before or by the router: the variant of the error (`DomainError::Validation`,
    /// `DomainError::Workflow::CatalogValidation`, ...), never a value.
    Refused(String),
    /// Sent, and the read-back of the static replay did not show the change.
    ReadBack,
    /// Planned against the replayed router (every pre-read decoded) and not sent: a
    /// multi-step workflow whose steps a static replay cannot follow.
    Planned,
    /// An answer of the router could not be read: the decode detail (command, path,
    /// kinds; never a value).
    Unreadable(String),
    /// Any other failure, by class.
    Failed(&'static str),
}

/// Whether `outcome` is acceptable: anything but an unreadable answer or a failure.
pub(crate) const fn acceptable(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Outcome::Verified | Outcome::Refused(_) | Outcome::ReadBack | Outcome::Planned
    )
}

/// Every key of the committed real-shape fixtures into `keys`: the router's own vocabulary
/// and the synthetic aliases of their names.
fn collect(value: &Value, keys: &mut BTreeSet<String>) {
    match value {
        Value::Object(members) => {
            for (name, member) in members {
                let _first: bool = keys.insert(name.clone());
                collect(member, keys);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect(item, keys)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// The keys the committed fixtures hold.
fn vocabulary() -> &'static BTreeSet<String> {
    static KEYS: OnceLock<BTreeSet<String>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let mut keys = BTreeSet::new();
        if let Ok(replay) = Replay::committed() {
            for name in replay.names() {
                if let Some(value) = replay.json(name) {
                    collect(value, &mut keys);
                }
            }
        }
        keys
    })
}

/// `path` of a decode detail with every key the committed fixtures do not hold replaced by `*`,
/// so a name a user chose never reaches a failure text; the index and the shape stay.
fn masked(path: &str) -> String {
    path.split('.')
        .map(|segment| {
            let key = segment.split('[').next().unwrap_or_default();
            if ["", "$", "*", "?"].contains(&key) || vocabulary().contains(key) {
                segment.to_owned()
            } else {
                format!("*{}", segment.strip_prefix(key).unwrap_or_default())
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// The unreadable outcome of `detail`: its resource, the masked path and the problem.
fn unreadable(detail: &DecodeDetail) -> Outcome {
    let mut shown = detail.clone();
    shown.path = masked(&detail.path);
    Outcome::Unreadable(shown.to_string())
}

/// The variants `error` names, `prefix` first and each nested variant after it, from its
/// debug text: the identifiers that open each level, never a quoted text or a number.
fn variants(prefix: &str, error: &impl fmt::Debug) -> String {
    let text = format!("{error:?}");
    let mut names = vec![prefix.to_owned()];
    let mut rest = text.as_str();
    loop {
        let name: String = rest
            .chars()
            .take_while(|letter| letter.is_ascii_alphanumeric() || *letter == '_')
            .collect();
        if name.is_empty() {
            break;
        }
        let after = rest.strip_prefix(name.as_str()).unwrap_or_default();
        names.push(name);
        match after.strip_prefix('(') {
            Some(inner) => rest = inner,
            None => break,
        }
    }
    names.join("::")
}

/// The class of a workflow error, or `None` when it is no class of its own.
fn workflow(error: &WorkflowError) -> Option<Outcome> {
    if let WorkflowError::Rci(rci) = error {
        return Some(rci_class(rci));
    }
    if matches!(error, WorkflowError::VerificationFailed { field: _ }) {
        return Some(Outcome::ReadBack);
    }
    if matches!(
        error,
        WorkflowError::CatalogValidation { issues: _ } | WorkflowError::Refused(_)
    ) {
        return Some(Outcome::Refused(variants("WorkflowError", error)));
    }
    if matches!(
        error,
        WorkflowError::InvalidResponse
            | WorkflowError::UndecodableConfig
            | WorkflowError::UnexpectedBody
    ) {
        return Some(Outcome::Unreadable(
            "workflow: unreadable router answer".to_owned(),
        ));
    }
    if matches!(
        error,
        WorkflowError::RouterBusy { actor: _ } | WorkflowError::Conflict { agent: _ }
    ) {
        return Some(Outcome::Failed(
            "workflow: router busy or conflicting change",
        ));
    }
    if matches!(error, WorkflowError::SecretCommand(_)) {
        return Some(Outcome::Refused(variants("WorkflowError", error)));
    }
    if matches!(
        error,
        WorkflowError::State(_) | WorkflowError::Backup(_) | WorkflowError::Audit(_)
    ) {
        return Some(Outcome::Failed("workflow: local state, backup or audit"));
    }
    None
}

/// The class of a request error.
fn rci_class(error: &RciError) -> Outcome {
    if let RciError::Decode(detail) = error {
        return unreadable(detail);
    }
    if let RciError::Rci {
        pointer: _,
        code,
        ident,
        message: _,
    } = error
    {
        return Outcome::Refused(format!("RciError::Rci {ident} {code}"));
    }
    if matches!(error, RciError::NotFound) {
        return Outcome::Refused(variants("RciError", error));
    }
    Outcome::Failed("request failed")
}

/// The class of `result`.
pub(crate) fn of<T>(result: &kcc_domain::Result<T>) -> Outcome {
    let Err(error) = result else {
        return Outcome::Verified;
    };
    if let DomainError::UnreadableAnswer(detail) = error {
        return unreadable(detail);
    }
    if let DomainError::Rci(rci) = error {
        return rci_class(rci);
    }
    if let DomainError::Workflow(inner) = error {
        return workflow(inner).unwrap_or(Outcome::Failed("workflow failed"));
    }
    if matches!(error, DomainError::InvalidResponse) {
        return Outcome::Unreadable("domain: invalid router response".to_owned());
    }
    if matches!(
        error,
        DomainError::SafetyAbort
            | DomainError::RouteCountMismatch
            | DomainError::FirewallVerificationFailed
    ) {
        return Outcome::ReadBack;
    }
    Outcome::Refused(variants("DomainError", error))
}

/// The label of `outcome` in the report: its class, and for a refusal the variant of its
/// error.
pub(crate) fn label(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Refused(variant) => format!("refused {variant}"),
        Outcome::Verified
        | Outcome::ReadBack
        | Outcome::Planned
        | Outcome::Unreadable(_)
        | Outcome::Failed(_) => name(outcome).to_owned(),
    }
}

/// The name of an outcome class in the report.
pub(crate) const fn name(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Verified => "verified",
        Outcome::Refused(_) => "refused",
        Outcome::ReadBack => "read-back differs",
        Outcome::Planned => "planned only",
        Outcome::Unreadable(_) => "UNREADABLE",
        Outcome::Failed(_) => "FAILED",
    }
}

#[cfg(test)]
mod tests {
    use super::masked;

    /// Todo 31: a decode path keeps the router's own keys, its indexes and its shape, and
    /// replaces a name the committed fixtures do not hold, so a failure of the live suite
    /// never echoes a name a user chose.
    #[test]
    fn a_decode_path_never_shows_a_name_the_fixtures_do_not_hold() {
        assert_eq!(
            masked("$.Bridge0.inherit[2].planted-user-name"),
            "$.Bridge0.inherit[2].*"
        );
        assert_eq!(masked("$.planted-user-name[0].?"), "$.*[0].?");
        assert_eq!(masked("$"), "$");
    }
}
