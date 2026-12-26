//! The value-free migration failures and what each one means on every surface.

use kcc_domain::configuration::bracket::ArmedFate;
use kcc_i18n::{bundle::MessageKey, keys};
use serde::{
    Deserialize, Serialize,
    de::{IntoDeserializer, value},
};
use thiserror::Error;

/// Value-free migration failures; front ends localize these stable categories.
///
/// The serialized variant name is a stable contract: job records, wizard and preset
/// records, CLI `--json` output and MCP results keep it. New variants only add names.
#[derive(Clone, Copy, Debug, Deserialize, Error, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum ApplyError {
    /// Components changed the inventory; the caller must collect and review a fresh plan.
    #[error("migration inventory changed; review a new plan")]
    ReplanRequired,
    /// Firmware acknowledgement is absent.
    #[error("unverified firmware tier")]
    UnverifiedFirmwareTier,
    /// Reviewed fingerprints no longer match.
    #[error("migration plan drift")]
    Drift,
    /// Source and target have the same origin.
    #[error("source and target origins collide")]
    SameRouter,
    /// Authentication or source acquisition failed.
    #[error("migration source unavailable")]
    Source,
    /// Target firmware is too old or unknown.
    #[error("incompatible target firmware")]
    Firmware,
    /// The target reports neither a system mode kcc knows nor a fail-safe timer; nothing was sent.
    #[error("target recovery mechanism unknown")]
    ModeUnknown,
    /// The target's fail-safe mode was already on; it was left on and nothing was applied.
    #[error("the target's recovery timer is already on")]
    TimerInUse,
    /// Only the arm's answer showed the target's fail-safe mode was already on: nothing was
    /// applied, and the countdown that arm started is running.
    #[error("the target's recovery timer was already on; the arm started its countdown")]
    CountdownStarted,
    /// Agreements require confirmation of their current text.
    #[error("router agreement confirmation required")]
    AgreementRequired,
    /// Required operator password is missing.
    #[error("router password required")]
    PasswordRequired,
    /// An option or command failed boundary validation.
    #[error("invalid migration input")]
    Validation,
    /// Protected workflow refused the operation.
    #[error("migration workflow failed")]
    Workflow,
    /// Verified work remains applied but its recovery timer could not be disarmed.
    #[error("migration recovery timer remains armed")]
    DisarmFailed,
    /// Configuration was saved, but recovery disarm could not be confirmed.
    #[error("migration configuration saved; recovery timer remains armed")]
    SavedDisarmFailed,
    /// Arming was not confirmed and its cleanup failed: nothing was sent, but recovery may be armed.
    #[error("the change was not sent; the recovery timer may be armed")]
    ArmUnconfirmed,
    /// Closing could not be confirmed, so recovery must still be treated as armed.
    #[error("migration closing outcome unknown; recovery timer remains armed")]
    FinishFailed,
    /// The rollback request was accepted, but the restarting router did not return in time.
    #[error("migration rollback sent; target restarting")]
    RollbackRestarting,
    /// The live configuration was committed, but saving startup configuration failed. A
    /// finish no longer reports it (the commit itself saves); stored records still parse.
    #[error("migration committed but was not saved to the startup configuration")]
    CommittedSaveFailed,
    /// A router line failed under the selected stop policy.
    #[error("migration stopped on command error")]
    Stopped,
    /// Read-back or health checks failed.
    #[error("migration verification failed")]
    Verification,
    /// Router recovery restored the original startup state after timer expiry.
    #[error("migration rolled back by router")]
    RolledBackByRouter,
    /// Router did not return within the recovery bound.
    #[error("migration target unreachable")]
    Unreachable,
    /// The caller cancelled the job.
    #[error("migration cancelled")]
    Cancelled,
    /// Job admission failed.
    #[error("migration job unavailable")]
    Job,
    /// A shared-state identifier collision refused admission before router contact.
    #[error("migration job could not be started; retry")]
    JobStart,
    /// Hardware identity differs for raw restore.
    #[error("raw restore hardware mismatch")]
    HardwareMismatch,
}

impl ApplyError {
    /// Whether a failed finish leaves recovery armed or its disarm unconfirmed.
    #[inline]
    #[must_use]
    pub const fn recovery_armed(self) -> bool {
        self.fate().is_some()
    }

    /// What the failure left on the router when the recovery timer may still be armed;
    /// `None` when the timer is off or was never armed.
    #[inline]
    #[must_use]
    pub const fn fate(self) -> Option<ArmedFate> {
        match self {
            Self::DisarmFailed => Some(ArmedFate::Applied),
            Self::SavedDisarmFailed => Some(ArmedFate::Saved),
            Self::ArmUnconfirmed => Some(ArmedFate::NotSent),
            Self::FinishFailed => Some(ArmedFate::Unknown),
            Self::CountdownStarted => Some(ArmedFate::CountdownStarted),
            Self::ReplanRequired
            | Self::TimerInUse
            | Self::UnverifiedFirmwareTier
            | Self::Drift
            | Self::SameRouter
            | Self::Source
            | Self::Firmware
            | Self::ModeUnknown
            | Self::AgreementRequired
            | Self::PasswordRequired
            | Self::Validation
            | Self::Workflow
            | Self::RollbackRestarting
            | Self::CommittedSaveFailed
            | Self::Stopped
            | Self::Verification
            | Self::RolledBackByRouter
            | Self::Unreachable
            | Self::Cancelled
            | Self::Job
            | Self::JobStart
            | Self::HardwareMismatch => None,
        }
    }

    /// The sentence every surface shows for this failure.
    #[inline]
    #[must_use]
    pub const fn message_key(self) -> MessageKey {
        match self {
            Self::DisarmFailed => ArmedFate::Applied.message_key(),
            Self::SavedDisarmFailed => ArmedFate::Saved.message_key(),
            Self::ArmUnconfirmed => ArmedFate::NotSent.message_key(),
            Self::FinishFailed => ArmedFate::Unknown.message_key(),
            Self::CountdownStarted => ArmedFate::CountdownStarted.message_key(),
            Self::ReplanRequired => keys::MIGRATE_APPLY_REPLAN,
            Self::Drift => keys::CLI_PLAN_CHANGED,
            Self::UnverifiedFirmwareTier => keys::MIGRATE_APPLY_TIER,
            Self::ModeUnknown => keys::MANAGEMENT_MODE_UNKNOWN,
            Self::TimerInUse => keys::MANAGEMENT_TIMER_IN_USE,
            Self::AgreementRequired => keys::MIGRATE_APPLY_AGREEMENT,
            Self::RollbackRestarting => keys::MIGRATE_ROLLBACK_SAVED,
            Self::CommittedSaveFailed => keys::MIGRATE_COMMITTED_NOT_SAVED,
            Self::RolledBackByRouter => keys::MIGRATE_APPLY_ROUTER_ROLLBACK,
            Self::JobStart => keys::MIGRATE_JOB_START_FAILED,
            Self::SameRouter
            | Self::Source
            | Self::Firmware
            | Self::PasswordRequired
            | Self::Validation
            | Self::Workflow
            | Self::Stopped
            | Self::Verification
            | Self::Unreachable
            | Self::Cancelled
            | Self::Job
            | Self::HardwareMismatch => keys::MIGRATE_APPLY_FAILED,
        }
    }

    /// The failure whose serialized name is `name`; `None` for a name no variant
    /// carries, such as one an older or newer kcc wrote.
    #[inline]
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::deserialize(IntoDeserializer::<value::Error>::into_deserializer(name)).ok()
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use kcc_domain::configuration::bracket::ArmedFate;
    use kcc_i18n::{bundle::MessageKey, keys};

    use super::ApplyError;

    /// Every variant with the message and recovery fate every surface reports for it.
    const ROWS: [(ApplyError, MessageKey, Option<ArmedFate>); 27] = [
        (ApplyError::TimerInUse, keys::MANAGEMENT_TIMER_IN_USE, None),
        (ApplyError::ReplanRequired, keys::MIGRATE_APPLY_REPLAN, None),
        (
            ApplyError::UnverifiedFirmwareTier,
            keys::MIGRATE_APPLY_TIER,
            None,
        ),
        (ApplyError::Drift, keys::CLI_PLAN_CHANGED, None),
        (ApplyError::SameRouter, keys::MIGRATE_APPLY_FAILED, None),
        (ApplyError::Source, keys::MIGRATE_APPLY_FAILED, None),
        (ApplyError::Firmware, keys::MIGRATE_APPLY_FAILED, None),
        (ApplyError::ModeUnknown, keys::MANAGEMENT_MODE_UNKNOWN, None),
        (
            ApplyError::AgreementRequired,
            keys::MIGRATE_APPLY_AGREEMENT,
            None,
        ),
        (
            ApplyError::PasswordRequired,
            keys::MIGRATE_APPLY_FAILED,
            None,
        ),
        (ApplyError::Validation, keys::MIGRATE_APPLY_FAILED, None),
        (ApplyError::Workflow, keys::MIGRATE_APPLY_FAILED, None),
        (
            ApplyError::DisarmFailed,
            keys::MANAGEMENT_DISARM_FAILED,
            Some(ArmedFate::Applied),
        ),
        (
            ApplyError::SavedDisarmFailed,
            keys::FINISH_SAVED_ARMED,
            Some(ArmedFate::Saved),
        ),
        (
            ApplyError::ArmUnconfirmed,
            keys::MANAGEMENT_NOT_SENT_ARMED,
            Some(ArmedFate::NotSent),
        ),
        (
            ApplyError::FinishFailed,
            keys::MANAGEMENT_OUTCOME_UNKNOWN_ARMED,
            Some(ArmedFate::Unknown),
        ),
        (
            ApplyError::RollbackRestarting,
            keys::MIGRATE_ROLLBACK_SAVED,
            None,
        ),
        (
            ApplyError::CommittedSaveFailed,
            keys::MIGRATE_COMMITTED_NOT_SAVED,
            None,
        ),
        (ApplyError::Stopped, keys::MIGRATE_APPLY_FAILED, None),
        (ApplyError::Verification, keys::MIGRATE_APPLY_FAILED, None),
        (
            ApplyError::RolledBackByRouter,
            keys::MIGRATE_APPLY_ROUTER_ROLLBACK,
            None,
        ),
        (ApplyError::Unreachable, keys::MIGRATE_APPLY_FAILED, None),
        (ApplyError::Cancelled, keys::MIGRATE_APPLY_FAILED, None),
        (ApplyError::Job, keys::MIGRATE_APPLY_FAILED, None),
        (ApplyError::JobStart, keys::MIGRATE_JOB_START_FAILED, None),
        (
            ApplyError::HardwareMismatch,
            keys::MIGRATE_APPLY_FAILED,
            None,
        ),
        (
            ApplyError::CountdownStarted,
            keys::MANAGEMENT_COUNTDOWN_STARTED,
            Some(ArmedFate::CountdownStarted),
        ),
    ];

    /// The row of `error`; the exhaustive match makes a new variant fail to compile here.
    const fn row(error: ApplyError) -> usize {
        match error {
            ApplyError::TimerInUse => 0,
            ApplyError::ReplanRequired => 1,
            ApplyError::UnverifiedFirmwareTier => 2,
            ApplyError::Drift => 3,
            ApplyError::SameRouter => 4,
            ApplyError::Source => 5,
            ApplyError::Firmware => 6,
            ApplyError::ModeUnknown => 7,
            ApplyError::AgreementRequired => 8,
            ApplyError::PasswordRequired => 9,
            ApplyError::Validation => 10,
            ApplyError::Workflow => 11,
            ApplyError::DisarmFailed => 12,
            ApplyError::SavedDisarmFailed => 13,
            ApplyError::ArmUnconfirmed => 14,
            ApplyError::FinishFailed => 15,
            ApplyError::RollbackRestarting => 16,
            ApplyError::CommittedSaveFailed => 17,
            ApplyError::Stopped => 18,
            ApplyError::Verification => 19,
            ApplyError::RolledBackByRouter => 20,
            ApplyError::Unreachable => 21,
            ApplyError::Cancelled => 22,
            ApplyError::Job => 23,
            ApplyError::JobStart => 24,
            ApplyError::HardwareMismatch => 25,
            ApplyError::CountdownStarted => 26,
        }
    }

    /// The persisted name parses back, the fate decides whether recovery is armed, and
    /// each variant has its one message.
    #[test]
    fn every_failure_has_one_name_fate_and_message() {
        for (index, (error, key, fate)) in ROWS.into_iter().enumerate() {
            assert_eq!(row(error), index, "{error:?}");
            let name = serde_json::to_value(error)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_default();
            assert_eq!(ApplyError::from_name(&name), Some(error), "{name}");
            assert_eq!(error.fate(), fate, "{error:?}");
            assert_eq!(error.recovery_armed(), fate.is_some(), "{error:?}");
            assert_eq!(error.message_key(), key, "{error:?}");
        }
    }

    /// A name no variant carries (an older or a corrupted record) is not a failure kcc
    /// knows.
    #[test]
    fn unknown_names_parse_to_nothing() {
        for name in ["", "Disarm", "disarm_failed", "ReplanRequired "] {
            assert_eq!(ApplyError::from_name(name), None, "{name:?}");
        }
    }
}
