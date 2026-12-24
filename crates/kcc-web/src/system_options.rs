//! The router options on `/ui/r/{router}/system/general`: caption, CDN mode, zRAM, the
//! hardware accelerator, the conntrack limits and the operating mode.
//!
//! The mode is read only. Every other option has an Edit dialog (a value, or a switch for
//! zRAM, an accelerator engine and the lockout), and the options with a value of their own
//! have a Reset that returns them to the router's default after a confirmation. The CDN
//! mode, zRAM and the accelerator apply when the router restarts: the page says so and
//! never restarts it.
//!
//! Routes (route table: `Read`; every change re-checks its operation's permissions):
//!
//! - `GET|POST /ui/r/{router}/system/general/option/{option}`: the dialog and the change
//!   (`Write`).
//! - `GET|POST /ui/r/{router}/system/general/option/{option}/reset`: the confirmation and the
//!   return to the router's default (`Write`).

mod form;
mod reads;
mod region;
mod setting;

use axum::{
    Form, Router,
    extract::{Path, State},
    response::Response,
    routing::get,
};
use kcc_domain::{RouterCtx, system};
use kcc_i18n::{bundle::tr, keys};

pub(crate) use self::region::Region;
use self::setting::Setting;
use crate::{
    WebState,
    authz::CurrentUser,
    markup::Rendered,
    page_kit::{
        change::Change,
        confirm::{Ask, Dialog, Resubmit, Words},
        gate::Controls,
        request::{Params, missing, rendered},
        respond::Answer,
        submit::{Formless, Planned, Submission},
    },
    system_pages::shared::unread,
};

/// The option routes.
pub(crate) fn routes() -> Router<WebState> {
    Router::new()
        .route(
            "/ui/r/{router}/system/general/option/{option}",
            get(dialog).post(change),
        )
        .route(
            "/ui/r/{router}/system/general/option/{option}/reset",
            get(reset_dialog).post(reset),
        )
}

/// The refreshed region of `router` after a change, with the restart notice when the option
/// changed applies at the next restart.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
async fn refreshed(
    domain: &RouterCtx,
    (router, user): (&str, &CurrentUser),
    restart: bool,
) -> Option<Rendered> {
    let controls = Controls::new(user.role(), router)
        .with_operations(system::DESCRIPTOR.write_ops, Some(&domain.catalog));
    let region = Region::read(domain, user.locale(), router, &controls)
        .await
        .out_of_band()
        .with_restart_notice(restart);
    rendered(&region)
}

/// `GET /ui/r/{router}/system/general/option/{option}`: the dialog with the current value.
///
/// # Errors
///
/// Answers 404 for an option the page does not have, the failure in the page's outcome
/// region when the option cannot be read, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let option = Setting::from_slug(&slug).ok_or_else(missing)?;
    let action = option.operation().open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let current = match reads::current(&domain, option).await {
        Ok(current) => current,
        Err(problem) => return Err(unread(action, &problem).await),
    };
    Ok(form::dialog(option, &router, action.locale(), &current).show())
}

/// `POST /ui/r/{router}/system/general/option/{option}`: checks the form, plans it with the
/// system domain, runs it and answers with its outcome and the region read back.
///
/// # Errors
///
/// Answers the dialog with its field error (422) when a value is invalid, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn change(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let option = Setting::from_slug(&slug).ok_or_else(missing)?;
    let action = option.operation().open(&state, &user, &router).await?;
    let params = Params::of(pairs);
    let dialog =
        form::dialog(option, &router, action.locale(), &form::Current::default()).values(&params);
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/system/general/option/{slug}"),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, dialog, resubmit)
        .submit(
            |typed| form::check(option, typed),
            async |chosen, domain| {
                let operation = chosen.plan(domain).await?;
                let request = system::setting::request(&operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| refreshed(domain, (&router, &user), option.restart()).await,
        )
        .await)
}

/// `GET /ui/r/{router}/system/general/option/{option}/reset`: the confirmation of the return
/// to the router's default.
///
/// # Errors
///
/// Answers 404 for an option that has no reset, and what the kit answers when the router or
/// the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn reset_dialog(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let option = Setting::from_slug(&slug)
        .filter(|found| found.resettable())
        .ok_or_else(missing)?;
    let action = option.operation().open(&state, &user, &router).await?;
    let locale = action.locale();
    let words = Words::new(
        tr(locale, option.label(), None),
        tr(locale, keys::WEB_SYSTEM_OPTIONS_RESET_TEXT, None),
        tr(locale, keys::WEB_SYSTEM_OPTIONS_RESET, None),
    );
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/system/general/option/{slug}/reset"),
        "#page-outcome",
    );
    Ok(Dialog::new(locale, words, resubmit)
        .asking(Ask::Button)
        .show())
}

/// `POST /ui/r/{router}/system/general/option/{option}/reset`: returns the option to the
/// router's default.
///
/// # Errors
///
/// Answers 404 for an option that has no reset, and what the kit answers when the router or
/// the permission is missing, or when the option is already at its default.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn reset(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let option = Setting::from_slug(&slug)
        .filter(|found| found.resettable())
        .ok_or_else(missing)?;
    let action = option.operation().open(&state, &user, &router).await?;
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/system/general/option/{slug}/reset"),
        "#page-outcome",
    );
    Ok(
        Submission::new(action, &Params::of(pairs), Formless, resubmit)
            .submit(
                |_params| Ok(()),
                async |(), domain| {
                    let operation = form::plan_reset(option, domain).await?;
                    let request = system::setting::request(&operation)?;
                    Ok(Planned::of(&[operation], Change::Cli(request)))
                },
                async |domain| refreshed(domain, (&router, &user), option.restart()).await,
            )
            .await,
    )
}
