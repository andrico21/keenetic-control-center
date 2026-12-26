//! Why a router write did not complete, and the one warning it leaves.
//!
//! Every write a change set sends that the router refused, that did not apply, or whose
//! read-back could not be read logs exactly one WARN here, whichever surface sent it and
//! whether or not its caller keeps the error (a bracket drops its disarm's error). The line
//! names the router, the write's catalog family (`raw` for a line outside the catalog), the
//! cause class, the read-back resource and, for the router's own refusal, its ident and
//! code. The router's message and the values the write sent are never logged: no free text,
//! name, value, address or secret.

use kcc_catalog::ValidatedRequest;
use kcc_i18n::{bundle::MessageKey, keys};
use kcc_rci::{RciClient, RciError};

use super::{
    VerificationSpec, WorkflowError,
    credential::{Baseline, Proof},
    verification,
};

/// Why a router write did not complete.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum WriteCause {
    /// The router answered the write with an error status.
    Refused,
    /// The router accepted the write, but its read-back does not show it.
    NotApplied,
    /// The router's answer, or the read-back after the write, could not be read.
    Unreadable,
}

impl WriteCause {
    /// The cause class of `error`, the failure of a write or of its read-back; `None` for a
    /// failure that is not about the router's answer (permission, conflict, audit, ...).
    #[inline]
    #[must_use]
    pub const fn of(error: &WorkflowError) -> Option<Self> {
        match error {
            WorkflowError::Rci(rci) => Some(Self::of_rci(rci)),
            WorkflowError::AccountIncomplete {
                name: _,
                removed: _,
                cause,
            } => Self::of(cause),
            WorkflowError::VerificationFailed { field: _ } => Some(Self::NotApplied),
            WorkflowError::UndecodableConfig
            | WorkflowError::UnexpectedBody
            | WorkflowError::InvalidResponse => Some(Self::Unreadable),
            WorkflowError::SecretCommand(_)
            | WorkflowError::RouterBusy { actor: _ }
            | WorkflowError::PermissionDenied { router: _ }
            | WorkflowError::CatalogValidation { issues: _ }
            | WorkflowError::Conflict { agent: _ }
            | WorkflowError::State(_)
            | WorkflowError::Registry(_)
            | WorkflowError::Backup(_)
            | WorkflowError::Audit(_)
            | WorkflowError::UnsupportedFirmware
            | WorkflowError::Refused(_)
            | WorkflowError::SaveTimeout
            | WorkflowError::RecoveryTimerInUse
            | WorkflowError::Unowned => None,
        }
    }

    /// The cause class of `error`, a router request's failure: the router's error status
    /// is a refusal, anything else an answer kcc could not read.
    #[inline]
    #[must_use]
    pub const fn of_rci(error: &RciError) -> Self {
        if matches!(
            error,
            RciError::Rci {
                pointer: _,
                code: _,
                ident: _,
                message: _
            }
        ) {
            Self::Refused
        } else {
            Self::Unreadable
        }
    }

    /// The stable name the warning carries.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::NotApplied => "not_applied",
            Self::Unreadable => "unreadable",
        }
    }

    /// The sentence that names the cause to the user.
    #[inline]
    #[must_use]
    pub const fn message_key(self) -> MessageKey {
        match self {
            Self::Refused => keys::WRITE_CAUSE_REFUSED,
            Self::NotApplied => keys::WRITE_CAUSE_NOT_APPLIED,
            Self::Unreadable => keys::WRITE_CAUSE_UNREADABLE,
        }
    }
}

/// One write a change set sends: where its failures are logged, and what they never show.
pub(super) struct Written<'set> {
    /// The router profile id.
    router: &'set str,
    /// The catalog paths of the write's requests, comma-separated; `raw` for a line outside
    /// the catalog.
    family: String,
}

impl<'set> Written<'set> {
    /// The write of `requests` to `router`.
    pub(super) fn new<'request, I>(router: &'set str, requests: I) -> Self
    where
        I: IntoIterator<Item = &'request ValidatedRequest>,
    {
        let mut paths: Vec<&str> = Vec::new();
        for request in requests {
            for path in families(request) {
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
        }
        Self {
            router,
            family: paths.join(","),
        }
    }

    /// Logs `error`, the failure of the whole write, and returns it.
    pub(super) fn failed(&self, error: WorkflowError) -> WorkflowError {
        if let Some(cause) = WriteCause::of(&error) {
            self.warn(&self.family, cause, None, rci(&error));
        }
        error
    }

    /// Logs `error`, the router's answer to the one item `request` of the write.
    pub(super) fn item(&self, request: &ValidatedRequest, error: &WorkflowError) {
        if let Some(cause) = WriteCause::of(error) {
            self.warn(&families(request).join(","), cause, None, rci(error));
        }
    }

    /// Logs `error`, the router's answer to the one batch item `request` of the write.
    pub(super) fn item_rci(&self, request: &ValidatedRequest, error: &RciError) {
        self.warn(
            &families(request).join(","),
            WriteCause::of_rci(error),
            None,
            Some(error),
        );
    }

    /// Checks every read-back of the write in order and logs the first that fails.
    ///
    /// # Errors
    /// The failed read-back's [`WorkflowError`].
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an
    // orphaned router session. Apart from that, only reads router state.
    pub(super) async fn verified(
        &self,
        client: &RciClient,
        specs: &[VerificationSpec],
        baseline: &Baseline,
    ) -> Result<bool, WorkflowError> {
        let mut password_unverified = false;
        for spec in specs {
            let read = verification::verify(client, spec, baseline).await;
            password_unverified |= matches!(read, Ok(Proof::Unreported));
            if let Err(error) = read {
                let cause = if matches!(error, WorkflowError::VerificationFailed { field: _ }) {
                    WriteCause::NotApplied
                } else {
                    WriteCause::Unreadable
                };
                let resource = spec
                    .path
                    .iter()
                    .take(2)
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(" ");
                self.warn(&self.family, cause, Some(&resource), rci(&error));
                return Err(error);
            }
        }
        Ok(password_unverified)
    }

    /// The one warning of a failed write.
    fn warn(
        &self,
        family: &str,
        cause: WriteCause,
        read_back: Option<&str>,
        error: Option<&RciError>,
    ) {
        let (ident, code) = match error {
            Some(RciError::Rci {
                pointer: _,
                code,
                ident,
                message: _,
            }) => (Some(ident.as_str()), Some(code.as_str())),
            _ => (None, None),
        };
        tracing::warn!(
            router = self.router,
            family,
            cause = cause.as_str(),
            read_back,
            ident,
            code,
            "router write failed"
        );
    }
}

/// The catalog paths a request is logged under: its own path, the paths of its commands for
/// a root body, which has none, or `raw` for a request outside the catalog, whose path is
/// the line itself.
fn families(request: &ValidatedRequest) -> Vec<&str> {
    if request.unvalidated {
        return vec!["raw"];
    }
    if !request.path.is_empty() {
        return vec![request.path.as_str()];
    }
    let mut paths = Vec::new();
    for path in request
        .persisted_paths
        .iter()
        .chain(&request.ordinary_paths)
        .map(String::as_str)
    {
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    paths
}

/// The router request failure inside `error`, if it is one.
const fn rci(error: &WorkflowError) -> Option<&RciError> {
    if let WorkflowError::Rci(inner) = error {
        Some(inner)
    } else {
        None
    }
}
