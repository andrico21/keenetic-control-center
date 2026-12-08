//! Which failures of the change workflow were raised before it sent a line.

use kcc_app::{
    audit::AuditError,
    backups::BackupError,
    persist::StateError,
    registry::RegistryError,
    workflow::{SecretCommandError, WorkflowError, refusal::Refusal},
};
use kcc_rci::RciError;

use super::raised_before_the_send;

/// A failure raised before the first line is sent is told from one that may follow a line the
/// router already ran.
///
/// The first kind means nothing of the addition is on the router, so no network is looked for
/// and none is removed; the second may leave a half-made network, which the compensation reads
/// and removes if it is the addition's.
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
