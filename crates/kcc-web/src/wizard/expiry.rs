//! The end of an apply nobody finishes: its window runs out and kcc lets go of the target.
//!
//! The settler hands the applier to the run's live view and starts one [`expire`] per
//! apply. A kept-alive run moves its window on. Once the window has passed, it ends the run: a
//! run without a timer as closed with the changes left unsaved; a run with one has its
//! fail-safe mode turned off first and ends as rolled back by the router, or, when that
//! could not be verified, as unverified, naming the command that turns the mode off. The
//! applier (and with it the router's write lease) is dropped and the target freed. A choice
//! made before then has taken the applier, and nothing happens.

use alloc::sync::Arc;
use core::time::Duration;

use kcc_migrate::apply::Applier;
use tokio::time::sleep;

use super::{
    finishing::Finishing,
    live::Live,
    service::{Session, Wizards},
    services::Services,
};
use crate::{WebState, authz::CurrentUser};

/// The apply an [`expire`] watches.
pub(crate) struct Watched<F>
where
    F: Finishing,
{
    /// Web services, for the time and the run's files.
    state: WebState,
    /// Who started the apply.
    user: CurrentUser,
    /// The wizards, to free the target.
    wizards: Arc<Wizards<F>>,
    /// The run's session, for its turn.
    session: Arc<Session<F>>,
    /// The apply.
    live: Arc<Live>,
    /// The run id.
    id: String,
    /// The target router.
    target: String,
}

impl<F> Watched<F>
where
    F: Finishing,
{
    /// The apply `live` of run `id` on `target`, started by `user`, whose run keeps
    /// `session` in `wizards`.
    pub(crate) fn new(
        (state, user): (WebState, CurrentUser),
        (wizards, session, live): (Arc<Wizards<F>>, Arc<Session<F>>, Arc<Live>),
        (id, target): (String, String),
    ) -> Self {
        Self {
            state,
            user,
            wizards,
            session,
            live,
            id,
            target,
        }
    }
}

/// Waits `left`, the rest of the run's window, and for as long as renewals move it on,
/// then ends the apply of `watched` unless a choice ended it first.
// NOT cancel-safe: the record write may be abandoned; cancelled while waiting, the
// applier stays where it was.
pub(crate) async fn expire<F>(watched: Watched<F>, left: Duration)
where
    F: Finishing,
{
    let mut wait = left;
    let Watched {
        state,
        user,
        wizards,
        session,
        live,
        id,
        target,
    } = watched;
    let (turn, applier) = loop {
        sleep(wait).await;
        let turn = session.turn().await;
        if !session
            .live()
            .is_some_and(|current| Arc::ptr_eq(&current, &live))
        {
            return;
        }
        let mut slot = live.applier().await;
        match slot.as_ref().map(Applier::window_left) {
            None => return,
            Some(more) if more.is_zero() => {
                let Some(applier) = slot.take() else {
                    return;
                };
                break (turn, applier);
            }
            Some(more) => wait = more,
        }
        drop(slot);
        drop(turn);
    };
    session.set_live(None);
    tracing::warn!(id, target, "apply not finished in its window; released");
    // The target stays claimed until the router is back and its fail-safe mode is off; the
    // run records a rollback only after both were seen.
    let how = release::<F>(applier, &target).await;
    end::<F>(&state, &user, (&id, how)).await;
    wizards.release(&target, &id);
    drop(turn);
}

/// Turns off what the run of `applier` left on `target` once its window passed, frees
/// the router's write lease and returns how the run ended.
// NOT cancel-safe: the disarm can reach the router before the caller receives its result.
async fn release<F>(mut applier: Applier, target: &str) -> F::Finish
where
    F: Finishing,
{
    if !applier.uses_fail_safe() {
        return F::LEFT_UNSAVED;
    }
    match applier.expire().await {
        Ok(()) => F::ROLLED_BACK_BY_ROUTER,
        Err(error) => {
            tracing::error!(%error, target, "the router's rollback was not verified");
            F::ROLLBACK_UNVERIFIED
        }
    }
}

/// Ends run `id`, started by `user`, as `how`, and deletes what it sealed for its apply.
// NOT cancel-safe: dropped, a record write or deletion in flight still completes.
async fn end<F>(state: &WebState, user: &CurrentUser, (id, how): (&str, F::Finish))
where
    F: Finishing,
{
    let Ok(services) = Services::of(state, user) else {
        return;
    };
    match services.store().load::<F>(id).await {
        Ok(Some(record)) => close(services, record, how).await,
        Ok(None) => tracing::error!(id, "run record missing at its apply's expiry"),
        Err(error) => tracing::error!(%error, "run record unreadable at its apply's expiry"),
    }
}

/// Saves `record` ended as `how` and deletes what its run sealed.
// NOT cancel-safe: dropped, a record write or deletion in flight still completes.
async fn close<F>(services: Services<'_>, mut record: F, how: F::Finish)
where
    F: Finishing,
{
    record.finish(how, services.state().unix_seconds());
    if let Err(error) = services.store().save(&record).await {
        tracing::error!(%error, "expired apply could not be recorded");
    }
    F::discard(services, record.id()).await;
}
