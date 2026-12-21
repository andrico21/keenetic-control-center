//! Conversions of router, workflow and domain errors into CLI failures.

use kcc_app::workflow::{WorkflowError, refusal::Refusal, write_cause::WriteCause};
use kcc_domain::DomainError;
use kcc_i18n::keys;
use kcc_rci::RciError;

use super::exit::{Detail, Exit, Failure, denied};

impl From<RciError> for Failure {
    fn from(error: RciError) -> Self {
        let exit = match &error {
            RciError::Auth(_) => Exit::Auth,
            RciError::Validation => Exit::Validation,
            RciError::Policy => Exit::Policy,
            RciError::Transport(_)
            | RciError::Timeout
            | RciError::Http { status: _ }
            | RciError::Rci {
                pointer: _,
                code: _,
                ident: _,
                message: _,
            }
            | RciError::NotFound
            | RciError::MethodNotAllowed
            | RciError::BodyTooLarge
            | RciError::Decode(_)
            | _ => Exit::Router,
        };
        Self::text(exit, &error)
    }
}

impl From<WorkflowError> for Failure {
    fn from(error: WorkflowError) -> Self {
        let cause = WriteCause::of(&error);
        classified(error).caused(cause)
    }
}

/// The failure of a workflow error, classed by its kind.
fn classified(error: WorkflowError) -> Failure {
    let exit = match error {
        WorkflowError::Rci(inner) => return inner.into(),
        WorkflowError::Registry(inner) => return inner.into(),
        WorkflowError::PermissionDenied { router } => return denied(&router),
        WorkflowError::CatalogValidation { issues } => {
            return Failure::new(Exit::Validation, Detail::Issues(issues));
        }
        WorkflowError::SecretCommand(_) => Exit::Validation,
        WorkflowError::RouterBusy { actor: _ } | WorkflowError::Conflict { agent: _ } => {
            Exit::Conflict
        }
        WorkflowError::VerificationFailed { field: _ } => {
            return Failure::text(Exit::Router, &error).headlined(keys::CLI_ERROR_NOT_APPLIED);
        }
        WorkflowError::Refused(refusal) => return refused(refusal),
        WorkflowError::RecoveryTimerInUse => {
            return Failure::headline_only(Exit::Conflict, keys::MANAGEMENT_TIMER_IN_USE);
        }
        WorkflowError::InvalidResponse
        | WorkflowError::UnsupportedFirmware
        | WorkflowError::UndecodableConfig
        | WorkflowError::UnexpectedBody
        | WorkflowError::SaveTimeout => Exit::Router,
        WorkflowError::State(_)
        | WorkflowError::Backup(_)
        | WorkflowError::Audit(_)
        | WorkflowError::Unowned
        | _ => Exit::Generic,
    };
    Failure::text(exit, &error)
}

/// The failure of a change the planning layer refused, classed as its domain error is.
fn refused(refusal: Refusal) -> Failure {
    let exit = match refusal {
        Refusal::ProtectedAccount => {
            return Failure::message(Exit::Policy, keys::CLI_PROFILE_LOGIN_PROTECTED, &[]);
        }
        Refusal::InvalidInput | Refusal::ConfirmationMismatch => Exit::Validation,
        Refusal::ConfirmationRequired => Exit::Policy,
        Refusal::Unsafe => Exit::Router,
        // A refusal this version does not know.
        _ => Exit::Generic,
    };
    Failure::text(exit, &refusal)
}

impl From<DomainError> for Failure {
    fn from(error: DomainError) -> Self {
        let exit = match error {
            DomainError::Rci(inner) => return inner.into(),
            DomainError::Workflow(inner) => return inner.into(),
            DomainError::Validation { issues } => {
                return Self::new(Exit::Validation, Detail::Issues(issues));
            }
            DomainError::ProtectedAccount => {
                return Self::message(Exit::Policy, keys::CLI_PROFILE_LOGIN_PROTECTED, &[]);
            }
            DomainError::FirewallVerificationFailed => {
                return Self::message(Exit::Router, keys::CLI_ERROR_FIREWALL_VERIFICATION, &[]);
            }
            DomainError::EntwareDriveInUse => {
                return Self::message(Exit::Policy, keys::DOMAINS_ENTWARE_DRIVE_IN_USE, &[]);
            }
            DomainError::ItemHidden => {
                return Self::message(Exit::Validation, keys::DOMAINS_ITEM_HIDDEN, &[]);
            }
            DomainError::InvalidFilePath => {
                return Self::message(Exit::Validation, keys::DOMAINS_FILE_INVALID_PATH, &[]);
            }
            DomainError::FileKindMismatch => {
                return Self::message(Exit::Validation, keys::DOMAINS_FILE_KIND_MISMATCH, &[]);
            }
            DomainError::DirectoryNotEmpty => {
                return Self::message(Exit::Validation, keys::DOMAINS_FILE_DIR_NOT_EMPTY, &[]);
            }
            DomainError::SystemFile => {
                return Self::message(Exit::Policy, keys::DOMAINS_FILE_SYSTEM, &[]);
            }
            DomainError::BackupPasswordRequired => {
                return Self::message(
                    Exit::Validation,
                    keys::DOMAINS_BACKUP_PASSWORD_REQUIRED,
                    &[],
                );
            }
            DomainError::FileTooLarge => {
                return Self::message(Exit::Validation, keys::DOMAINS_FILE_TOO_LARGE, &[]);
            }
            DomainError::PermissionDenied | DomainError::ConfirmationRequired => Exit::Policy,
            DomainError::InvalidResponse
            | DomainError::UnreadableAnswer(_)
            | DomainError::SafetyAbort
            | DomainError::RouteCountMismatch => Exit::Router,
            DomainError::ConfirmationMismatch
            | DomainError::StaticLeaseOutsidePool
            | DomainError::StaticLeaseAddressInUse
            | DomainError::InvalidCliToken
            | DomainError::DnsServerAbsent
            | DomainError::DnsEntryAbsent
            | DomainError::DnsEntryExists
            | DomainError::RouteAbsent
            | DomainError::RouteAmbiguous
            | DomainError::NatEntryAbsent
            | DomainError::ItemAbsent
            | DomainError::ItemAmbiguous
            | DomainError::ItemExists
            | DomainError::FilterProfileInUse
            | DomainError::ComponentMissing
            | DomainError::DhcpPoolInUse
            | DomainError::ScheduleInUse
            | _ => Exit::Validation,
        };
        Self::text(exit, &error)
    }
}
