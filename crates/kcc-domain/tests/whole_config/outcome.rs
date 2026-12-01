//! The value-free outcome class of one replayed write operation.

use kcc_app::workflow::WorkflowError;
use kcc_domain::DomainError;
use kcc_rci::RciError;

/// What one replayed operation did.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Outcome {
    /// Sent and verified by its read-back.
    Verified,
    /// Refused before or by the router with a typed reason.
    Refused(&'static str),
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

/// The class of a workflow error, or `None` when it is no class of its own.
fn workflow(error: &WorkflowError) -> Option<Outcome> {
    if let WorkflowError::Rci(rci) = error {
        return Some(rci_class(rci));
    }
    if matches!(error, WorkflowError::VerificationFailed { field: _ }) {
        return Some(Outcome::ReadBack);
    }
    if matches!(error, WorkflowError::CatalogValidation { issues: _ }) {
        return Some(Outcome::Refused("catalog validation"));
    }
    if matches!(error, WorkflowError::Refused(_)) {
        return Some(Outcome::Refused("router refusal"));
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
        return Some(Outcome::Refused("command not renderable"));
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
        return Outcome::Unreadable(detail.to_string());
    }
    if matches!(
        error,
        RciError::Rci {
            pointer: _,
            code: _,
            ident: _,
            message: _
        }
    ) {
        return Outcome::Refused("router refusal");
    }
    if matches!(error, RciError::NotFound) {
        return Outcome::Refused("router: no such resource");
    }
    Outcome::Failed("request failed")
}

/// The class of `result`.
pub(crate) fn of<T>(result: &kcc_domain::Result<T>) -> Outcome {
    let Err(error) = result else {
        return Outcome::Verified;
    };
    if let DomainError::UnreadableAnswer(detail) = error {
        return Outcome::Unreadable(detail.to_string());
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
    if matches!(error, DomainError::Validation { issues: _ }) {
        return Outcome::Refused("catalog validation");
    }
    if matches!(
        error,
        DomainError::SafetyAbort
            | DomainError::RouteCountMismatch
            | DomainError::FirewallVerificationFailed
    ) {
        return Outcome::ReadBack;
    }
    Outcome::Refused("typed domain refusal")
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
