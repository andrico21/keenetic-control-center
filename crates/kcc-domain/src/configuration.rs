//! Configuration persistence and recovery safety operations.

use alloc::{collections::BTreeMap, vec};
use core::{ops::RangeInclusive, result::Result as CoreResult};

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, CliChangeResult, LastChange, WorkflowError, fail_safe},
};
use kcc_catalog::Risk;
use kcc_rci::{RciBody, capabilities::SystemMode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use self::{
    apply_needs::ApplyNeeds,
    timer::{Timer, cli_request},
};
use crate::{
    DomainDescriptor, DomainError, DomainId, OperationDescriptor, Result, RouterCtx, descriptor,
    read_show,
};

pub mod apply_needs;
pub mod bracket;
pub mod close;
pub mod recovery;
mod timer;

/// Tolerant fail-safe state nested in `show last-change`.
///
/// A 5.1.10 router reports `action`, `time-left`, `unsaved`, `rollback` and `blocked`;
/// [`FailSafeState::armed`] and [`FailSafeState::seconds_left`] read that shape, and the
/// boolean `active` of the older manuals only when there is no `action`.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct FailSafeState {
    /// The boolean `active` member of the older manuals, which a 5.1.10 router does not
    /// send; read [`FailSafeState::armed`], which takes it only without an `action`.
    pub active: Option<bool>,
    /// A `remaining` member, which a 5.1.10 router does not send; read
    /// [`FailSafeState::seconds_left`] instead.
    pub remaining: Option<u64>,
    /// What the armed timer does (`reboot`); empty while the timer is off.
    pub action: Option<String>,
    /// Seconds before the armed timer fires, when reported.
    #[serde(rename = "time-left")]
    pub time_left: Option<u64>,
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl FailSafeState {
    /// Whether the timer is armed: its `action` names what it does; without an `action`, a
    /// true `active`. An `action` of `null` reads as absent here, and an object with neither
    /// is not armed.
    #[inline]
    #[must_use]
    pub fn armed(&self) -> bool {
        self.action
            .as_deref()
            .map_or_else(|| self.active == Some(true), fail_safe::action_armed)
    }

    /// Seconds before the armed timer fires, when reported.
    #[inline]
    #[must_use]
    pub const fn seconds_left(&self) -> Option<u64> {
        self.time_left
    }
}

/// Tolerant `show last-change` model.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct LastChangeState {
    /// Running configuration checksum.
    pub checksum: Option<String>,
    /// Whether running differs from startup.
    pub unsaved: Option<bool>,
    /// Last-changing agent.
    pub agent: Option<String>,
    /// Last-changing user.
    pub user: Option<String>,
    /// Fail-safe state.
    #[serde(rename = "fail-safe")]
    pub fail_safe: Option<FailSafeState>,
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// System mode used to select the safety mechanism.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SafetyMode {
    /// Router mode implements the native configuration fail-safe timer.
    Router,
    /// Other modes fall back to a scheduled reboot.
    ScheduledReboot,
}

/// Length of the recovery timer kcc arms around a management change.
pub const MANAGEMENT_SECONDS: u64 = 300;

/// Recovery timer lengths accepted for an operator-chosen timer.
pub const TIMER_RANGE: RangeInclusive<u64> = 300..=3600;

/// The router reports neither a system mode kcc knows nor a fail-safe timer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
#[error("the router's recovery mechanism cannot be determined")]
#[non_exhaustive]
pub struct ModeUnknown;

impl SafetyMode {
    /// Chooses the recovery mechanism from a detected system mode and the baseline
    /// `show last-change`.
    ///
    /// A router that reports no mode uses the fail-safe timer only when its last-change state
    /// carries a fail-safe object that says whether the timer is armed ([`fail_safe::armed`]).
    ///
    /// # Errors
    ///
    /// Returns [`ModeUnknown`] for a mode kcc does not know, or an unreported mode without
    /// a fail-safe timer.
    #[inline]
    pub fn decide(
        mode: Option<&SystemMode>,
        baseline: &LastChange,
    ) -> CoreResult<Self, ModeUnknown> {
        match mode {
            Some(SystemMode::Router) => Ok(Self::Router),
            Some(SystemMode::Extender | SystemMode::Ap | SystemMode::Repeater) => {
                Ok(Self::ScheduledReboot)
            }
            None if fail_safe::armed(&baseline.fail_safe).is_some() => Ok(Self::Router),
            Some(_) | None => Err(ModeUnknown),
        }
    }

    /// Chooses the recovery mechanism from the facts a change set captured when it began.
    ///
    /// # Errors
    ///
    /// Returns [`ModeUnknown`] under the rules of [`Self::decide`].
    #[inline]
    pub fn for_change(changes: &ChangeSet) -> CoreResult<Self, ModeUnknown> {
        Self::decide(changes.system_mode(), changes.baseline())
    }
}

/// Configuration safety operations.
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct SafetyNet;

/// Configuration read inventory.
const READS: &[OperationDescriptor] = &[descriptor::read("last_change", "show last-change")];

/// Configuration write inventory.
const WRITES: &[OperationDescriptor] = &[
    OperationDescriptor {
        persists_immediately: true,
        ..descriptor::operation(
            "save",
            "system configuration save",
            Risk::Write,
            Permission::Save,
        )
    },
    descriptor::operation(
        "fail_safe_arm",
        "system configuration fail-safe timer",
        Risk::Destructive,
        Permission::Destructive,
    ),
    descriptor::operation(
        "fail_safe_keep_alive",
        "system configuration fail-safe keep-alive",
        Risk::Write,
        Permission::Destructive,
    ),
    OperationDescriptor {
        persists_immediately: true,
        ..descriptor::operation(
            "fail_safe_commit",
            "system configuration fail-safe commit",
            Risk::Write,
            Permission::Save,
        )
    },
    descriptor::operation(
        "fail_safe_rollback",
        "system configuration fail-safe rollback",
        Risk::Destructive,
        Permission::Destructive,
    ),
];

/// Configuration domain metadata.
pub const DESCRIPTOR: DomainDescriptor = DomainDescriptor {
    id: DomainId::Configuration,
    read_ops: READS,
    write_ops: WRITES,
    required_components: &[],
};

impl SafetyNet {
    /// Authority of an explicit, user-chosen rollback.
    ///
    /// A timer armed, kept alive or disarmed around a change is authorized by that change's
    /// own permission instead.
    pub const CONTROL_PERMISSION: Permission = Permission::Destructive;

    /// Permissions a migration, preset, or settings copy needs before it contacts any
    /// router: `Read`, `Migrate`, `Write` and `Save` for the run and its keep or save
    /// finish, plus `Destructive` when `needs` names a step that reboots or rolls back.
    #[must_use]
    #[inline]
    pub fn apply_permissions(needs: ApplyNeeds) -> Vec<Permission> {
        let mut permissions = vec![
            Permission::Read,
            Permission::Migrate,
            Permission::Write,
            Permission::Save,
        ];
        if needs.destructive() {
            permissions.push(Permission::Destructive);
        }
        permissions
    }

    /// Permissions a change needs: its own `permission`, plus [`Permission::Destructive`] for
    /// a destructive risk, and [`Permission::Read`] for [`Permission::Diagnostics`] (a
    /// diagnostic is useless without reading its result, and the Web and the CLI require the
    /// pair). The recovery timer kcc arms around a management change needs nothing more than
    /// the change itself.
    #[must_use]
    #[inline]
    pub fn required(permission: Permission, risk: Risk) -> Vec<Permission> {
        let mut required = vec![permission];
        if permission == Permission::Diagnostics {
            required.push(Permission::Read);
        }
        if risk >= Risk::Destructive && permission != Permission::Destructive {
            required.push(Permission::Destructive);
        }
        required
    }

    /// Arms native fail-safe in router mode or scheduled reboot otherwise, authorized by
    /// `permission`, the permission of the change it protects.
    ///
    /// # Errors
    ///
    /// Returns an error when the change workflow fails: dispatch, read-back or audit (a
    /// [`WorkflowError`]).
    // NOT cancel-safe: cancelled after the CLI request is sent, the fail-safe or reboot timer
    // is armed and fires while the caller believes nothing was armed.
    #[inline]
    pub async fn arm(
        changes: &mut ChangeSet,
        router: &RouterCtx,
        mode: SafetyMode,
        seconds: u64,
        permission: Permission,
    ) -> CoreResult<CliChangeResult, WorkflowError> {
        let request = cli_request(router, Timer::Arm { mode, seconds }, permission)?;
        changes.apply_cli(request).await
    }

    /// Disarms the selected safety mechanism without saving other changes, authorized by
    /// `permission`, the permission of the change it protected. It skips the conflict check
    /// and the backup of a configuration change ([`ChangeSet::apply_recovery`]), so that no
    /// local refusal keeps the timer running.
    ///
    /// # Errors
    ///
    /// Returns an error when the change workflow fails: dispatch, read-back or audit (a
    /// [`WorkflowError`]).
    // NOT cancel-safe: cancelled after the CLI request is sent, the timer may already be disarmed
    // while the caller still treats it as armed.
    #[inline]
    pub async fn disarm(
        changes: &mut ChangeSet,
        router: &RouterCtx,
        mode: SafetyMode,
        permission: Permission,
    ) -> CoreResult<CliChangeResult, WorkflowError> {
        let request = cli_request(router, Timer::Disarm(mode), permission)?;
        changes.apply_recovery(request).await
    }

    /// Restarts the native fail-safe countdown, authorized by `permission`, the permission
    /// of the change it protects; like [`Self::disarm`], without the conflict check and the
    /// backup.
    ///
    /// # Errors
    ///
    /// Returns an error when the change workflow fails: dispatch, read-back or audit (a
    /// [`WorkflowError`]).
    // NOT cancel-safe: cancelled after the CLI request is sent, the countdown may be restarted
    // without the caller knowing.
    #[inline]
    pub async fn keep_alive(
        changes: &mut ChangeSet,
        router: &RouterCtx,
        permission: Permission,
    ) -> CoreResult<CliChangeResult, WorkflowError> {
        let request = cli_request(router, Timer::KeepAlive, permission)?;
        changes.apply_recovery(request).await
    }
}

/// Whether the router answered an arm with `Bumped up to N seconds`: its fail-safe mode was
/// on before the arm, whatever `show last-change` said while it was idle.
///
/// The arm replaced that mode's timer length, which the router does not report; a disarm
/// would turn off a setting that was there before.
#[must_use]
#[inline]
pub fn was_already_on(armed: &CliChangeResult) -> bool {
    const BUMPED: &str = "Bumped up";
    armed.responses.iter().any(|response| match response {
        RciBody::Json(answer) => answer
            .statuses
            .iter()
            .any(|(_pointer, status)| status.message.contains(BUMPED)),
        RciBody::Text(text) => text.contains(BUMPED),
        _ => false,
    })
}

/// Reads `show last-change`, including its fail-safe object.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read_last_change(router: &RouterCtx) -> Result<LastChangeState> {
    read_show(&router.client, &["show", "last-change"]).await
}

/// Converts the typed last-change model into the workflow identity when complete.
///
/// # Errors
///
/// Returns an error when a reply or a plan does not have the expected shape
/// ([`DomainError::InvalidResponse`]).
#[inline]
pub fn workflow_last_change(state: &LastChangeState) -> Result<LastChange> {
    Ok(LastChange::new(
        state.checksum.clone().ok_or(DomainError::InvalidResponse)?,
        state.agent.clone().unwrap_or_default(),
        state.user.clone().unwrap_or_default(),
        state.unsaved.unwrap_or(false),
        serde_json::to_value(state.fail_safe.as_ref())
            .map_err(|_error| DomainError::InvalidResponse)?,
    ))
}

#[cfg(test)]
mod tests;
