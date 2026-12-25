//! Leased migration jobs with explicit persistence and rollback.
//!
//! Replay uses serial one-item `parse_batch` requests so a rejected critical line
//! prevents later lines from reaching the router. Recovery is renewed after every
//! 50-line boundary (and during slower work). This deliberately trades wire batching
//! efficiency for exact stop-on-error behavior.

#![expect(
    clippy::pub_use,
    reason = "public applier facade separates lifecycle and report types"
)]

mod agreements;
mod bootstrap;
pub(crate) mod command;
mod components;
mod credential;
mod dispatch;
mod drift;
mod execute;
mod failure;
mod finish;
mod normalize;
mod preflight;
mod raw;
mod reconnect;
mod settle;
mod types;
mod verify;

use alloc::sync::Arc;
use core::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

#[expect(
    clippy::module_name_repetitions,
    reason = "the task specifies ApplyError and matching public apply types"
)]
pub use failure::ApplyError;
use kcc_app::{
    audit::AuditEvent,
    jobs::{JobContext, JobError, JobProgress, JobRunner, JobTarget},
    workflow::ChangeSet,
};
use kcc_domain::configuration::SafetyMode;
use kcc_rci::{RciClient, SecretBytes};
pub use raw::RawRestore;
use serde_json::json;
use tokio::sync::oneshot;
#[expect(
    clippy::module_name_repetitions,
    reason = "the task specifies ApplyError and matching public apply types"
)]
pub use types::{
    ApplyOptions, ApplyReport, ApplyRequest, ApplySource, ApplyWarning, Clock, SystemClock,
    WireGuardPublicKey,
};

/// Checks whether the migration applier can construct a protected request for `line`.
///
/// This is the planner's buildability boundary: catalog path presence alone is not enough for
/// context-leaf syntax that [`kcc_catalog::Catalog::validate_cli`] cannot represent yet.
#[inline]
#[must_use]
pub(crate) fn supports_line(catalog: &kcc_catalog::Catalog, line: &str) -> bool {
    command::build(catalog, line).is_ok()
}

use crate::planner::MigrationPlan;

/// A prepared migration; dropping one that armed a recovery timer leaves it armed.
#[derive(Debug)]
#[non_exhaustive]
pub struct Applier {
    /// Exclusive write lease retained through explicit finishing.
    changes: ChangeSet,
    /// Reviewed executable plan.
    plan: MigrationPlan,
    /// Original transport and credentials used after router rollback.
    original: Arc<RciClient>,
    /// Original startup configuration, also stored in the workflow's encrypted backup.
    backup: SecretBytes,
    /// Running configuration at preflight, retained for unplanned-difference checks.
    baseline: SecretBytes,
    /// The recovery timer the run armed; `None` when the operator did not ask for one.
    timer: Option<SafetyMode>,
    /// Execution choices and injected clock.
    options: ApplyOptions,
    /// Login credential valid after the lines applied so far.
    credential: credential::LoginCredential,
    /// Time of the most recent successful keep-alive.
    armed_at: Duration,
    /// Public value-free progress and verification report.
    report: ApplyReport,
}

impl Applier {
    /// Starts the complete apply as a persisted job, returning the lease through a completion channel.
    ///
    /// A preflight failure arrives on the channel at once.
    ///
    /// # Errors
    /// Returns job admission or persistence errors; preflight failures arrive on the channel.
    // NOT cancel-safe: once admitted, the persisted job continues independently.
    #[inline]
    pub async fn start(
        runner: &Arc<JobRunner>,
        request: ApplyRequest,
    ) -> Result<(String, oneshot::Receiver<Result<Self, ApplyError>>), ApplyError> {
        let router = request.target.clone();
        let locale = request.options.locale;
        let admission_audit = request.audit.clone();
        let admission_actor = request.actor.clone();
        let admission_target = request.target.clone();
        let admission_request_id = request.plan.plan_id.clone();
        let (sender, receiver) = oneshot::channel();
        let started = runner
            .start(
                "migration".to_owned(),
                JobTarget::Write(router),
                async move |context| {
                    let result = preflight::prepare(request).await;
                    match result {
                        Ok(mut applier) => {
                            let execution = applier.apply(&context).await;
                            let job_result = execution
                                .map_err(|_error| applier.report.message(applier.options.locale));
                            // The caller receives the lease even on partial failure for explicit rollback.
                            drop(sender.send(Ok(applier)));
                            job_result
                        }
                        Err(error) => {
                            let report = ApplyReport {
                                failure: Some(error),
                                ..ApplyReport::default()
                            };
                            let message = report.message(locale);
                            drop(sender.send(Err(error)));
                            Err(message)
                        }
                    }
                },
            )
            .await;
        let id = match started {
            Ok(id) => id,
            Err(JobError::IdCollision) => {
                let timestamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let event =
                    AuditEvent::new(timestamp, admission_actor, "migration.start".to_owned())
                        .with_router(admission_target)
                        .with_params(json!({"reason":"job_id_collision"}))
                        .with_result("refused".to_owned(), admission_request_id);
                drop(
                    admission_audit
                        .append(event)
                        .await
                        .map_err(|_error| ApplyError::Workflow)?,
                );
                return Err(ApplyError::JobStart);
            }
            Err(_) => return Err(ApplyError::Job),
        };
        Ok((id, receiver))
    }

    /// Checks preflight and backs up the target; arms recovery before configuration
    /// changes only when [`ApplyOptions::fail_safe`] asks for it.
    ///
    /// # Errors
    /// Returns typed preflight, authorization, drift, or safety-arm failures.
    // NOT cancel-safe: after arming, cancellation leaves the router safety timer active.
    #[inline]
    pub async fn prepare(request: ApplyRequest) -> Result<Self, ApplyError> {
        preflight::prepare(request).await
    }

    /// Executes the reviewed plan, reporting each line through its job context.
    ///
    /// # Errors
    /// Returns a stopped, verification, cancellation, or router rollback outcome.
    // NOT cancel-safe: completed writes remain unsaved under the armed timer.
    #[inline]
    pub async fn apply(&mut self, context: &JobContext) -> Result<(), ApplyError> {
        let result = execute::run(self, context).await;
        self.report.failure = result.as_ref().err().copied();
        context.structured_progress(JobProgress::OutputLine(
            self.report.message(self.options.locale),
        ));
        result
    }

    /// Returns value-free progress and verification results.
    #[inline]
    #[must_use]
    pub const fn report(&self) -> &ApplyReport {
        &self.report
    }

    /// Whether this run armed a recovery timer.
    #[inline]
    #[must_use]
    pub const fn uses_fail_safe(&self) -> bool {
        self.timer.is_some()
    }

    /// Restarts the countdown of the run's recovery timer while the operator has not yet
    /// kept or rolled back; sends nothing for a run without one or a finished run.
    ///
    /// # Errors
    /// Returns a protected workflow error or unreachability.
    // NOT cancel-safe: a transmitted keep-alive may renew the timer before cancellation.
    #[inline]
    pub async fn keep_alive(&mut self) -> Result<(), ApplyError> {
        if self.report.finished {
            return Ok(());
        }
        execute::keep_alive(self).await
    }

    /// Ends a run nobody finished within its window.
    ///
    /// A run with a recovery timer has been restored by the router by then: waits for the
    /// router and turns the fail-safe mode the run turned on off. A run without one is
    /// left as it is, unsaved.
    ///
    /// # Errors
    /// [`ApplyError::Unreachable`] when the restored router was not seen,
    /// [`ApplyError::FinishFailed`] when its fail-safe mode was not read back as off.
    // NOT cancel-safe: the disarm can reach the router before the caller receives its
    // result.
    #[inline]
    pub async fn expire(&mut self) -> Result<(), ApplyError> {
        if self.report.finished || self.timer.is_none() {
            return Ok(());
        }
        match finish::recover(self).await {
            Err(ApplyError::RolledBackByRouter) => Ok(()),
            other => other,
        }
    }

    /// How long the run stays open for finishing, on the apply's clock: from the last
    /// renewal, the interval and one second more, zero once it ran out.
    ///
    /// A run with a recovery timer has been restored by the router after this; one
    /// without stays as it is, unsaved. Keeping the applier (and its write lease) longer
    /// protects nothing.
    #[inline]
    #[must_use]
    pub fn window_left(&self) -> Duration {
        let elapsed = self.options.clock.now().saturating_sub(self.armed_at);
        Duration::from_secs(self.options.safety_seconds.saturating_add(1)).saturating_sub(elapsed)
    }

    /// Explicitly persists verified migration changes.
    ///
    /// # Errors
    /// Refuses unverified applies and reports conflicts, save, or audit failures.
    // NOT cancel-safe: a transmitted commit may persist changes before cancellation.
    #[inline]
    pub async fn commit(&mut self) -> Result<(), ApplyError> {
        finish::commit(self).await
    }

    /// Explicitly keeps verified changes running without saving them: the recovery timer
    /// is disarmed and the startup configuration stays as it was.
    ///
    /// # Errors
    /// Refuses unverified applies and reports conflicts or disarm failures.
    // NOT cancel-safe: a transmitted disarm may keep the changes before cancellation.
    #[inline]
    pub async fn keep_unsaved(&mut self) -> Result<(), ApplyError> {
        finish::keep_unsaved(self).await
    }

    /// Explicitly restores startup state and checks its pre-apply identity.
    ///
    /// A failed run whose startup state was already restored and proven sends nothing.
    ///
    /// # Errors
    /// Returns rollback, reconnect, or verification failures.
    // NOT cancel-safe: a transmitted rollback may reboot before cancellation.
    #[inline]
    pub async fn rollback(&mut self) -> Result<(), ApplyError> {
        finish::rollback(self).await
    }
}
