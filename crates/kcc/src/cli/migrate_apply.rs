//! Applying a reviewed migration plan.

extern crate alloc;

use alloc::sync::Arc;
use std::path::Path;

use kcc_app::{audit::Attempt, jobs::JobRunner, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_i18n::{bundle::MessageKey, keys};
use kcc_migrate::apply::{Applier, ApplyError, ApplyRequest};
use serde_json::{Value, json};
use tokio::{fs::read, sync::oneshot};

use super::{
    args_migrate::{FinishAction, PlanInput},
    change::note_timer,
    closing::Run,
    context::{Ctx, Services},
    domains::flagged,
    exit::{Exit, Failure, Outcome},
    files,
    migrate_plan::Planned,
    secret,
};

mod migrate_apply_finish;

/// Re-plans, checks the plan file, applies and finishes as asked.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes the target under its fail-safe timer.
pub(crate) async fn apply(
    ctx: &Ctx,
    services: &Services,
    input: &PlanInput,
    plan_file: &Path,
    (finish, safety_seconds, report_file): (FinishAction, u64, Option<&Path>),
) -> Outcome {
    let reviewed: Value = serde_json::from_slice(&read(plan_file).await?)?;
    let planned = Planned::make(ctx, services, input).await?;
    if reviewed.get("plan_id").and_then(Value::as_str) != Some(planned.plan().plan_id.as_str()) {
        return Err(Failure::message(
            Exit::Conflict,
            keys::CLI_PLAN_CHANGED,
            &[],
        ));
    }
    let (target, role, plan, source, management_password) = planned.into_parts();
    note_timer(ctx);
    let confirmation = secret::confirm(ctx.out(), ctx.globals(), Risk::Management, &target, false);
    ctx.confirmed(services, &target, confirmation).await?;
    if finish == FinishAction::Rollback {
        let rollback = secret::confirm(ctx.out(), ctx.globals(), Risk::Destructive, &target, false);
        ctx.confirmed(services, &target, rollback).await?;
    }
    let mut request = ApplyRequest::new(
        Arc::clone(services.workflow()),
        services.audit_log().clone(),
        ctx.principal().actor(),
        role,
        target.clone(),
        plan,
        source,
    );
    request.options.ack_documentation_tier = input.ack_documentation_tier;
    request.options.management_password = management_password;
    request.options.safety_seconds = safety_seconds;
    request.options.fail_safe = ctx.globals().fail_safe();
    request.options.locale = ctx.out().locale();
    reserve(ctx, services, &mut request).await?;
    let runner = job_runner(ctx, services).await?;
    let (job, done) = Applier::start(&runner, request)
        .await
        .map_err(apply_failure)?;
    let run = Run::new(&runner, job);
    let no_result = keys::CLI_MIGRATION_JOB_NO_RESULT;
    let mut applier = started(&run, done, no_result).await?;
    let report = applier.report().clone();
    let (action, rollback_restarting) =
        migrate_apply_finish::finish(ctx, services, &target, &mut applier, finish, report.failure)
            .await?;
    closed(&run, &applier);
    drop(applier);
    if let Some(path) = report_file {
        files::write_private(
            path,
            serde_json::to_string_pretty(&report)?.as_bytes(),
            false,
        )?;
    }
    let out = ctx.out();
    let document = flagged(
        json!({
            "router": target,
            "applied": report.applied.len(),
            "failed": report.failed.len(),
            "verified": report.verified,
            "finish": action,
            "failure": report.failure,
        }),
        "read_back_unreported",
        report.passwords_not_read_back(),
    );
    let mut human = if rollback_restarting {
        out.tr(keys::MIGRATE_ROLLBACK_SAVED, &[])
    } else if action == "rollback" && report.failure == Some(ApplyError::Verification) {
        out.tr(keys::MIGRATE_APPLY_RESTORED, &[])
    } else {
        report.message(out.locale())
    };
    if action == "keep" && report.failure.is_none() {
        human.push('\n');
        human.push_str(&out.tr(keys::CLI_MIGRATE_KEPT, &[]));
    }
    out.emit(&document, &human)?;
    report.failure.map_or(Ok(()), |failure| {
        if action == "keep" {
            Err(stopped_unsaved(failure, report.applied.len()))
        } else if failure == ApplyError::Verification && !rollback_restarting {
            Err(Failure::headline_only(
                Exit::Router,
                keys::MIGRATE_APPLY_RESTORED,
            ))
        } else {
            Err(stopped_report(
                failure,
                report.applied.len(),
                rollback_restarting,
            ))
        }
    })
}

/// The job store of this process.
///
/// # Errors
///
/// Returns the state failure.
// NOT cancel-safe: see `JobRunner::open`.
pub(crate) async fn job_runner(ctx: &Ctx, services: &Services) -> Result<Arc<JobRunner>, Failure> {
    JobRunner::open(
        ctx.state().clone(),
        Arc::clone(services.registry()),
        services.audit_log().clone(),
    )
    .await
    .map_err(|error| Failure::text(Exit::Generic, &error))
}

/// Waits for the apply of `run`, and records on it that its timer runs when it does: the
/// run armed one, or could not say it is off.
///
/// # Errors
///
/// Returns the apply's failure, or `no_result` when the job gave none.
// NOT cancel-safe: the job runs on; its record then does not say a timer runs.
pub(crate) async fn started(
    run: &Run<'_>,
    done: oneshot::Receiver<Result<Applier, ApplyError>>,
    no_result: MessageKey,
) -> Result<Applier, Failure> {
    let result = done.await;
    // The job's final record is written once it ended; ours comes after it.
    run.ended().await;
    let outcome = result.map_err(|_error| Failure::message(Exit::Generic, no_result, &[]))?;
    match outcome {
        Ok(applier) => {
            if applier.uses_fail_safe() {
                run.timer_left(true);
            }
            Ok(applier)
        }
        Err(error) => {
            if matches!(error, ApplyError::ArmUnconfirmed | ApplyError::FinishFailed) {
                run.timer_left(true);
            }
            Err(apply_failure(error))
        }
    }
}

/// Records on `run` that its timer is off once `applier` finished the run.
pub(crate) fn closed(run: &Run<'_>, applier: &Applier) {
    if applier.uses_fail_safe() && applier.report().finished {
        run.timer_left(false);
    }
}

/// The failure of a run that stopped after `applied` lines, which its finish rolled back.
///
/// It keeps the exit code of `failure`, and an armed fate keeps its own report. A rollback
/// the router accepted but did not prove (`rollback_restarting`) says the router is
/// restarting with its saved configuration; only a proven rollback says how many lines
/// were applied and that none of them remain.
pub(crate) fn stopped_report(
    failure: ApplyError,
    applied: usize,
    rollback_restarting: bool,
) -> Failure {
    let mapped = apply_failure(failure);
    if failure.fate().is_some() {
        return mapped;
    }
    if rollback_restarting {
        return Failure::message(mapped.exit(), keys::MIGRATE_ROLLBACK_SAVED, &[]);
    }
    Failure::message(
        mapped.exit(),
        keys::MIGRATE_APPLY_STOPPED_AFTER,
        &[("count", &applied.to_string())],
    )
}

/// The failure of a run without a timer that stopped after `applied` lines, which stay on
/// the router unsaved: kcc reboots no router unasked.
pub(crate) fn stopped_unsaved(failure: ApplyError, applied: usize) -> Failure {
    let mapped = apply_failure(failure);
    if failure.fate().is_some() {
        return mapped;
    }
    Failure::message(
        mapped.exit(),
        keys::MIGRATE_APPLY_STOPPED_UNSAVED,
        &[("count", &applied.to_string())],
    )
}

/// Takes the target's lease for `request` before its job is created; a busy router is
/// refused, and audited, without a job record.
///
/// # Errors
///
/// Returns the busy, permission, or state failure.
// NOT cancel-safe: the refusal audit may append after cancellation.
pub(crate) async fn reserve(ctx: &Ctx, services: &Services, request: &mut ApplyRequest) -> Outcome {
    match services
        .workflow()
        .reserve(&request.target, &request.actor, &request.role)
    {
        Ok(reservation) => {
            request.reservation = Some(reservation);
            Ok(())
        }
        Err(error) => {
            if let WorkflowError::RouterBusy { actor: _ } = &error {
                let reason = Attempt::Refused {
                    reason: "router_busy",
                };
                ctx.attempt(services, "cli.refused", Some(&request.target), reason)
                    .await;
            }
            Err(error.into())
        }
    }
}

/// Maps a migration failure to its exit code and its shared message.
pub(crate) fn apply_failure(error: ApplyError) -> Failure {
    if let Some(fate) = error.fate() {
        return Failure::armed(Exit::Router, fate);
    }
    let (exit, headline) = match error {
        ApplyError::UnverifiedFirmwareTier
        | ApplyError::AgreementRequired
        | ApplyError::Firmware
        | ApplyError::ModeUnknown => (Exit::Policy, false),
        ApplyError::Drift | ApplyError::ReplanRequired | ApplyError::TimerInUse => {
            (Exit::Conflict, false)
        }
        ApplyError::Validation
        | ApplyError::PasswordRequired
        | ApplyError::SameRouter
        | ApplyError::HardwareMismatch => (Exit::Validation, false),
        ApplyError::CommittedSaveFailed | ApplyError::RollbackRestarting => (Exit::Router, true),
        ApplyError::RolledBackByRouter
        | ApplyError::Source
        | ApplyError::Unreachable
        | ApplyError::Stopped
        | ApplyError::Verification
        | ApplyError::DisarmFailed
        | ApplyError::SavedDisarmFailed
        | ApplyError::ArmUnconfirmed
        | ApplyError::FinishFailed => (Exit::Router, false),
        ApplyError::JobStart
        | ApplyError::Workflow
        | ApplyError::Cancelled
        | ApplyError::Job
        | _ => (Exit::Generic, false),
    };
    if headline {
        Failure::headline_only(exit, error.message_key())
    } else {
        Failure::message(exit, error.message_key(), &[])
    }
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests;
