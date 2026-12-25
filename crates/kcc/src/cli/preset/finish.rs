//! Ending a preset run: keep the changes unsaved, save them, or roll back.

extern crate alloc;

use alloc::sync::Arc;
use core::time::Duration;
use std::io::{self, BufRead as _, IsTerminal as _, Write as _};

use kcc_app::{jobs::JobRunner, permissions::Permission};
use kcc_catalog::Risk;
use kcc_domain::configuration::{
    SafetyMode, SafetyNet,
    close::{Close, Closed, close},
};
use kcc_i18n::keys;
use kcc_migrate::apply::Applier;
use serde_json::{Value, json};
use tokio::{task::spawn_blocking, time::sleep};

use super::args::Finish;
use crate::cli::{
    change::{Gate, recovery_mode, run as run_change},
    closing::{reported, stays_on},
    context::{Ctx, Services, Target},
    exit::{Exit, Failure, Outcome},
    migrate_apply::apply_failure,
};

/// How often the prompt renews the run's timer.
const RENEWAL: Duration = Duration::from_secs(60);

/// The stable name of a finish action.
pub(super) const fn name(action: Finish) -> &'static str {
    match action {
        Finish::KeepUnsaved => "keep-unsaved",
        Finish::Save => "save",
        Finish::Rollback => "rollback",
    }
}

/// The finish action named on the command line, else the one chosen on the terminal.
///
/// # Errors
///
/// Returns the usage failure when neither is available (the changes stay unsaved, and an
/// armed timer keeps running), or the failure to renew the run's timer.
// NOT cancel-safe: a keep-alive sent to the router may be abandoned before its audit.
pub(super) async fn choose(
    ctx: &Ctx,
    chosen: Option<Finish>,
    (router, run): (&str, &str),
    applier: &mut Applier,
) -> Outcome<Finish> {
    if let Some(action) = chosen {
        return Ok(action);
    }
    let stdin = io::stdin();
    let left = || Failure::message(Exit::Usage, keys::CLI_PRESET_FINISH_LEFT, &[("value", run)]);
    if !stdin.is_terminal() {
        return Err(left());
    }
    let question = ctx
        .out()
        .tr(keys::CLI_PRESET_FINISH_ASK, &[("router", router)]);
    loop {
        {
            let mut stderr = io::stderr().lock();
            write!(stderr, "{question} ")?;
            stderr.flush()?;
        }
        // While the operator is at the prompt an armed timer must not fire unnoticed.
        let mut read = spawn_blocking(|| {
            let mut line = String::new();
            io::stdin()
                .lock()
                .read_line(&mut line)
                .map(|count| (count, line))
        });
        let answered = loop {
            tokio::select! {
                answered = &mut read => break answered,
                () = sleep(RENEWAL) => applier.keep_alive().await.map_err(apply_failure)?,
            }
        };
        let (count, line) = answered.map_err(|error| Failure::text(Exit::Generic, &error))??;
        if count == 0 {
            return Err(left());
        }
        match line.trim() {
            "keep-unsaved" => return Ok(Finish::KeepUnsaved),
            "save" => return Ok(Finish::Save),
            "rollback" => return Ok(Finish::Rollback),
            _ => {}
        }
    }
}

/// Ends the run on `target` through a fresh change set.
///
/// `--fail-safe` says the run armed the router's timer, which then still guards it.
/// Keeping and saving disarm under the run's `Migrate`; a rollback needs `Destructive`.
///
/// # Errors
///
/// Returns the policy refusal, a missing confirmation, or the workflow failure.
// NOT cancel-safe: the router may save, disarm or roll back before cancellation.
pub(super) async fn finalize(
    ctx: &Ctx,
    services: &Services,
    target: &Target,
    action: Finish,
) -> Outcome<Value> {
    let timer = if ctx.globals().fail_safe() {
        Some(recovery_mode(target).await?)
    } else {
        None
    };
    let gate = match action {
        Finish::KeepUnsaved => Gate::new(Risk::Write, Permission::Write, false),
        Finish::Save => Gate::new(Risk::Write, Permission::Save, false),
        Finish::Rollback => Gate::new(Risk::Destructive, Permission::Destructive, false),
    };
    let step = match action {
        Finish::KeepUnsaved => (Close::KeepUnsaved, Permission::Migrate),
        Finish::Save => (Close::Save, Permission::Migrate),
        Finish::Rollback => (Close::Rollback, SafetyNet::CONTROL_PERMISSION),
    };
    run_change(ctx, services, target, gate, async |changes, router| {
        let _: Closed = reported(ctx.out(), step.0, close(changes, router, timer, step).await)?;
        if step.0 == Close::Rollback && timer == Some(SafetyMode::Router) {
            stays_on(ctx.out());
        }
        Ok(json!({ "router": target.id(), "finish": name(action) }))
    })
    .await
}

/// `preset finish <run-id> <action>`: ends a run started by another process.
///
/// # Errors
///
/// Returns usage (unknown run), policy, confirmation or workflow failures.
// NOT cancel-safe: see `finalize`.
pub(super) async fn finish_run(
    ctx: &Ctx,
    services: &Services,
    run: &str,
    action: Finish,
) -> Outcome {
    let runner = JobRunner::open(
        ctx.state().clone(),
        Arc::clone(services.registry()),
        services.audit_log().clone(),
    )
    .await
    .map_err(|error| Failure::text(Exit::Generic, &error))?;
    let not_run = || Failure::message(Exit::Usage, keys::CLI_PRESET_NOT_RUN, &[("name", run)]);
    let record = runner.get(run).map_err(|_error| not_run())?;
    let router = record
        .router
        .filter(|_router| record.kind == "migration")
        .ok_or_else(not_run)?;
    let needed = if matches!(action, Finish::Rollback) {
        &[
            Permission::Read,
            Permission::Migrate,
            SafetyNet::CONTROL_PERMISSION,
        ][..]
    } else {
        &[Permission::Read, Permission::Migrate][..]
    };
    let target = ctx.target_named(services, router, needed).await?;
    let document = finalize(ctx, services, &target, action).await?;
    let out = ctx.out();
    out.emit(
        &document,
        &out.tr(
            keys::CLI_PRESET_FINISHED,
            &[
                ("name", run),
                ("router", target.id()),
                ("value", name(action)),
            ],
        ),
    )
}
