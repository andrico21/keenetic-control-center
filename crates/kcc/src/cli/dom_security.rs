//! Lockout and backup commands of `kcc system`.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::{
    ChangeOp, DomainError,
    storage::{backup_image, path::FilePath},
    system::{
        backup,
        lockout::{self, Policy},
        setting,
    },
};
use kcc_i18n::keys;
use serde_json::json;

use super::{
    args_dom_security::SecurityCommand,
    change::Gate,
    context::Ctx,
    dom_net::new_secret,
    domains::Session,
    exit::{Exit, Failure, Outcome},
};

/// Runs a lockout or backup command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn run(ctx: &Ctx, command: SecurityCommand) -> Outcome {
    let permission = match command {
        SecurityCommand::Lockouts | SecurityCommand::BackupStatus => Permission::Read,
        SecurityCommand::BackupDiscard | SecurityCommand::BackupCommit => Permission::Destructive,
        SecurityCommand::Lockout {
            service: _,
            threshold: _,
            duration: _,
            window: _,
            reset: _,
        }
        | SecurityCommand::BackupPassword { reset: _ }
        | SecurityCommand::BackupImage { path: _ } => Permission::Write,
    };
    let session = Session::open(ctx, permission).await?;
    let router = session.router();
    let operation = match command {
        SecurityCommand::Lockouts => return session.show(&lockout::read(router).await?),
        SecurityCommand::BackupStatus => return session.show(&backup::read(router).await?),
        SecurityCommand::Lockout {
            service,
            threshold,
            duration,
            window,
            reset,
        } => {
            lockout_plan(
                router,
                service.service(),
                (threshold, duration, window),
                reset,
            )
            .await?
        }
        SecurityCommand::BackupPassword { reset: true } => {
            backup::plan_password_clear(router).await?
        }
        SecurityCommand::BackupPassword { reset: false } => {
            backup::plan_password(router, new_secret(ctx, "backup")?).await?
        }
        SecurityCommand::BackupImage { path } => {
            let who = session.target();
            let destination = FilePath::parse(&path)?;
            let operation = backup_image::plan(router, who.id(), who.role(), &destination).await?;
            return session
                .cli(&operation, backup_image::change_request(&operation)?)
                .await;
        }
        SecurityCommand::BackupDiscard => backup::plan_reset(router).await?,
        SecurityCommand::BackupCommit => {
            let gate = Gate::new(Risk::Destructive, Permission::Destructive, false)
                .reporting(keys::CLI_DONE_TERMINAL);
            let id = session.target().id().to_owned();
            return session
                .change(gate, async |changes, context| {
                    drop(
                        backup::commit(changes, context, &id, &id)
                            .await
                            .map_err(|error| Failure::text(Exit::Router, &error))?,
                    );
                    Ok(json!({ "restarting": true }))
                })
                .await;
        }
    };
    session.cli(&operation, setting::request(&operation)?).await
}

/// Plans a service's policy from the three numbers, or its return to the router's default.
///
/// # Errors
///
/// Returns the planner's refusal as a failure, or a usage failure for a missing number.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
async fn lockout_plan(
    router: &kcc_domain::RouterCtx,
    service: lockout::Service,
    numbers: (Option<u32>, Option<u32>, Option<u32>),
    reset: bool,
) -> Result<ChangeOp, Failure> {
    if reset {
        return Ok(lockout::plan_remove(router, service).await?);
    }
    let (Some(threshold), Some(duration), Some(window)) = numbers else {
        return Err(Failure::from(DomainError::InvalidResponse));
    };
    Ok(lockout::plan(router, service, Policy::new(threshold, duration, window)?).await?)
}
