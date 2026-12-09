//! The one mapping of a domain failure met inside a change onto the workflow's words, and which
//! workflow failures are raised before a change sends its first line.

use kcc_app::workflow::{WorkflowError, refusal::Refusal};

use crate::{
    DomainError, keendns::access::apply::AccessError, mesh::RebootError,
    ntce::profile_add::ProfileAddError, segments::SegmentError, system::FactoryResetError,
    wifi::network_add::NetworkAddError,
};

/// The read-back field a firewall rule verification names.
const FIREWALL_RULE_FIELD: &str = "/interface/ip/access-group";

/// Whether `error` can only have been raised before the change sent its first line.
///
/// The change workflow refuses a change before it sends anything for a command that cannot be
/// built, a role that lacks the permission, a router that changed since the change set last
/// looked (the conflict check) and a backup that failed. Any other error may follow a
/// partially applied batch: a line the router refused after others it ran, a read-back that
/// does not show the lines, a dropped connection, an audit entry that was not written. The
/// error that says "partially applied" is the refused line's own, so it cannot be told from
/// one raised before the send: such an error is not in this list.
///
/// A multi-step change (a Wi-Fi network, an IPv6 subnet, an access mode) uses it for its first
/// change only: a refusal before a later change is sent follows lines of the earlier one.
pub(crate) const fn raised_before_the_send(error: &WorkflowError) -> bool {
    matches!(
        error,
        WorkflowError::SecretCommand(_)
            | WorkflowError::PermissionDenied { router: _ }
            | WorkflowError::Conflict { agent: _ }
            | WorkflowError::Backup(_)
    )
}

impl From<DomainError> for WorkflowError {
    /// The one mapping of a domain failure met inside a change onto the workflow's words:
    /// catalog findings, router errors, permission and read-back failures keep their kind,
    /// and the planning layer's own refusals keep why they refused.
    #[inline]
    fn from(error: DomainError) -> Self {
        match error {
            DomainError::Workflow(workflow) => workflow,
            DomainError::Rci(rci) => Self::Rci(rci),
            DomainError::Validation { issues } => Self::CatalogValidation { issues },
            DomainError::PermissionDenied => Self::PermissionDenied {
                router: String::new(),
            },
            DomainError::FirewallVerificationFailed => Self::VerificationFailed {
                field: FIREWALL_RULE_FIELD.to_owned(),
            },
            DomainError::InvalidResponse | DomainError::UnreadableAnswer(_) => Self::UnexpectedBody,
            DomainError::StaticLeaseOutsidePool
            | DomainError::StaticLeaseAddressInUse
            | DomainError::InvalidCliToken
            | DomainError::FirewallRuleAbsent
            | DomainError::DnsServerAbsent
            | DomainError::RouteAbsent
            | DomainError::RouteAmbiguous
            | DomainError::NatEntryAbsent
            | DomainError::DnsEntryAbsent
            | DomainError::DnsEntryExists
            | DomainError::ItemAbsent
            | DomainError::ItemAmbiguous
            | DomainError::ItemExists
            | DomainError::FilterProfileInUse
            | DomainError::DhcpPoolInUse
            | DomainError::ScheduleInUse => Self::Refused(Refusal::InvalidInput),
            DomainError::ConfirmationMismatch => Self::Refused(Refusal::ConfirmationMismatch),
            DomainError::ConfirmationRequired => Self::Refused(Refusal::ConfirmationRequired),
            DomainError::ProtectedAccount => Self::Refused(Refusal::ProtectedAccount),
            DomainError::SafetyAbort
            | DomainError::RouteCountMismatch
            | DomainError::EntwareDriveInUse => Self::Refused(Refusal::Unsafe),
        }
    }
}

impl From<FactoryResetError> for WorkflowError {
    /// The workflow's words for a refused reset, through the domain's one mapping.
    #[inline]
    fn from(error: FactoryResetError) -> Self {
        match error {
            FactoryResetError::ConfirmationMismatch => Self::Refused(Refusal::ConfirmationMismatch),
            FactoryResetError::Domain(domain) => domain.into(),
            FactoryResetError::Workflow(workflow) => workflow,
        }
    }
}

impl From<RebootError> for WorkflowError {
    /// The workflow's words for a failed member restart, through the domain's one mapping.
    #[inline]
    fn from(error: RebootError) -> Self {
        match error {
            RebootError::ConfirmationMismatch => Self::Refused(Refusal::ConfirmationMismatch),
            RebootError::Domain(domain) => domain.into(),
            RebootError::Workflow(workflow) => workflow,
        }
    }
}

impl From<NetworkAddError> for WorkflowError {
    /// The workflow's words for a failed Wi-Fi network addition: the error that stopped it,
    /// or the planning failure through the domain's one mapping.
    #[inline]
    fn from(error: NetworkAddError) -> Self {
        match error {
            NetworkAddError::Domain(domain) => domain.into(),
            NetworkAddError::NotCreated { source }
            | NetworkAddError::Removed { source }
            | NetworkAddError::NotRemoved {
                source,
                removal: _,
                may_be_enabled: _,
            }
            | NetworkAddError::NotOurs {
                source,
                may_be_enabled: _,
            }
            | NetworkAddError::Unread {
                source,
                may_be_enabled: _,
            } => *source,
        }
    }
}

impl From<ProfileAddError> for WorkflowError {
    /// The workflow's words for a failed application filter profile addition: the error that
    /// stopped it, or the planning failure through the domain's one mapping.
    #[inline]
    fn from(error: ProfileAddError) -> Self {
        match error {
            ProfileAddError::Domain(domain) => domain.into(),
            ProfileAddError::NotCreated { source }
            | ProfileAddError::Removed { source }
            | ProfileAddError::NotRemoved {
                source,
                removal: _,
                may_be_enabled: _,
            }
            | ProfileAddError::NotOurs {
                source,
                may_be_enabled: _,
            }
            | ProfileAddError::Unread {
                source,
                may_be_enabled: _,
            } => *source,
        }
    }
}

impl From<AccessError> for WorkflowError {
    /// The workflow's words for a failed access change: the error of the change that failed,
    /// or the planning failure through the domain's one mapping.
    #[inline]
    fn from(error: AccessError) -> Self {
        match error {
            AccessError::Domain(domain) => domain.into(),
            AccessError::Unchanged { source }
            | AccessError::Applied { source }
            | AccessError::Restored { source }
            | AccessError::LeftPrivate { source }
            | AccessError::NotRestored { source, restore: _ }
            | AccessError::NotOurs { source }
            | AccessError::Unread { source } => *source,
        }
    }
}

impl From<SegmentError> for WorkflowError {
    /// The workflow's words for a failed segment change: the failed step's own error, or
    /// the planning failure through the domain's one mapping.
    #[inline]
    fn from(error: SegmentError) -> Self {
        match error {
            SegmentError::Domain(domain) => domain.into(),
            SegmentError::StepFailed { step: _, source }
            | SegmentError::RollbackFailed {
                step: _,
                rollback_step: _,
                source,
            } => *source,
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test assertions are not rendered API documentation"
)]
mod tests {
    use kcc_app::{
        audit::AuditError,
        backups::BackupError,
        persist::StateError,
        registry::RegistryError,
        workflow::{SecretCommandError, WorkflowError, refusal::Refusal},
    };
    use kcc_catalog::ValidationIssue;
    use kcc_rci::RciError;

    use super::{FIREWALL_RULE_FIELD, raised_before_the_send};
    use crate::DomainError;

    /// W3-06: a domain failure keeps its kind inside a change.
    ///
    /// Every front end uses this one mapping: catalog findings, a permission refusal, a
    /// read-back failure and a planning refusal are not turned into an invalid response.
    #[test]
    fn a_domain_failure_keeps_its_kind_inside_a_change() {
        let findings = vec![ValidationIssue::InvalidCliSyntax];
        assert!(matches!(
            WorkflowError::from(DomainError::Validation { issues: findings.clone() }),
            WorkflowError::CatalogValidation { issues } if issues == findings
        ));
        assert!(matches!(
            WorkflowError::from(DomainError::PermissionDenied),
            WorkflowError::PermissionDenied { router: _ }
        ));
        assert!(matches!(
            WorkflowError::from(DomainError::FirewallVerificationFailed),
            WorkflowError::VerificationFailed { field } if field == FIREWALL_RULE_FIELD
        ));
        assert!(matches!(
            WorkflowError::from(DomainError::ProtectedAccount),
            WorkflowError::Refused(Refusal::ProtectedAccount)
        ));
    }

    /// A router answer kcc cannot read is the workflow's unexpected body, like an invalid
    /// response.
    #[test]
    fn an_unreadable_answer_is_an_unexpected_body() {
        let unreadable = DomainError::UnreadableAnswer(kcc_rci::not_json("show x", b"x"));
        assert!(matches!(
            WorkflowError::from(unreadable),
            WorkflowError::UnexpectedBody
        ));
        assert!(matches!(
            WorkflowError::from(DomainError::InvalidResponse),
            WorkflowError::UnexpectedBody
        ));
    }

    /// A failure raised before the first line is sent is told from one that may follow a line
    /// the router already ran.
    ///
    /// The first kind means nothing of an addition is on the router, so nothing is looked for
    /// and nothing is removed; the second may leave a half-made item, which the compensation
    /// reads and removes only if it is the addition's.
    #[test]
    fn a_refusal_before_the_first_line_is_told_from_a_failure_that_may_follow_one() {
        for before in [
            WorkflowError::SecretCommand(SecretCommandError::Template),
            WorkflowError::PermissionDenied {
                router: "router".to_owned(),
            },
            WorkflowError::Conflict {
                agent: "somebody".to_owned(),
            },
            WorkflowError::Backup(BackupError::NotFound {
                name: "backup".to_owned(),
            }),
        ] {
            assert!(raised_before_the_send(&before), "{before:?}");
        }
        for after in [
            WorkflowError::Rci(RciError::Validation),
            WorkflowError::VerificationFailed {
                field: "field".to_owned(),
            },
            WorkflowError::UnexpectedBody,
            WorkflowError::InvalidResponse,
            WorkflowError::RouterBusy {
                actor: "somebody".to_owned(),
            },
            WorkflowError::CatalogValidation { issues: Vec::new() },
            WorkflowError::State(StateError::StateLocked {
                path: "state".into(),
            }),
            WorkflowError::Registry(RegistryError::PermissionDenied {
                router: "router".to_owned(),
            }),
            WorkflowError::Audit(AuditError::WriterUnavailable),
            WorkflowError::UnsupportedFirmware,
            WorkflowError::UndecodableConfig,
            WorkflowError::Refused(Refusal::Unsafe),
            WorkflowError::SaveTimeout,
            WorkflowError::RecoveryTimerInUse,
            WorkflowError::Unowned,
        ] {
            assert!(!raised_before_the_send(&after), "{after:?}");
        }
    }
}
