//! Starting a prepared preset apply under the router's lease and ending it.

use kcc_app::workflow::WorkflowError;
use kcc_catalog::Catalog;
use kcc_domain::{
    RouterCtx,
    configuration::{LastChangeState, read_last_change},
};
use kcc_migrate::apply::{Applier, ApplyError, ApplyRequest};
use tokio::sync::oneshot;

use crate::server_schedules::actions::{ActionDeps, ActionResult, failed};

/// Reserves the router's lease for `request`, starts the applier's job, and ends the
/// apply once its verdict is in; the result carries the job, which has ended by then.
///
/// The request asks for no recovery timer: nobody watches a scheduled run.
// NOT cancel-safe: dropped after the job started, the applier runs on detached.
pub(super) async fn run(deps: &ActionDeps, mut request: ApplyRequest) -> ActionResult {
    match deps
        .workflow()
        .reserve(&request.target, &request.actor, &request.role)
    {
        Ok(reservation) => request.reservation = Some(reservation),
        Err(WorkflowError::RouterBusy { actor: _ }) => return ActionResult::Busy,
        Err(_error) => return failed("router"),
    }
    let router = request.target.clone();
    let (id, done) = match Applier::start(deps.jobs(), request).await {
        Ok(started) => started,
        // The job runner refuses a second write job on the router as a job error.
        Err(ApplyError::Job) => return ActionResult::Busy,
        Err(_error) => return failed("job_start"),
    };
    deps.claim_job(&id);
    let result = conclude(deps, &router, done).await;
    deps.jobs().ended(&id).await;
    result.in_job(id)
}

/// Waits for the applier of `router` and ends its run: a verified apply is kept unsaved,
/// and so is what a failed one sent, as undoing it would reboot the router.
// NOT cancel-safe: dropped while it waits, the outcome is lost.
async fn conclude(
    deps: &ActionDeps,
    router: &str,
    done: oneshot::Receiver<Result<Applier, ApplyError>>,
) -> ActionResult {
    let mut applier = match done.await {
        Ok(Ok(applier)) => applier,
        Ok(Err(_error)) => return failed("preset_failed"),
        Err(_lost) => return failed("job_lost"),
    };
    if applier.report().failure.is_some() {
        return failed("preset_stopped_unsaved");
    }
    if applier.keep_unsaved().await.is_err() {
        return failed("preset_state_unknown");
    }
    drop(applier);
    let checksum = last_change(deps, router)
        .await
        .and_then(|state| state.checksum);
    ActionResult::Done {
        unsaved: true,
        checksum,
        job: None,
    }
}

/// `show last-change` of `router` through its shared client, which signs in again when
/// the router restarted; `None` when the router does not answer.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, reads.
async fn last_change(deps: &ActionDeps, router: &str) -> Option<LastChangeState> {
    let info = deps.registry().poll_info(router).await.ok()?;
    let catalog = Catalog::for_router(&info).ok()?;
    let client = deps.registry().client(router).await.ok()?;
    read_last_change(&RouterCtx::new(client, catalog))
        .await
        .ok()
}
