//! Indicators, buttons and USB at `/ui/r/{router}/system/device`: what each LED shows,
//! what each button press runs, the indicator power mode and the router's USB settings.
//!
//! The maps belong to the hardware of the router the page reads. Every row has an Edit
//! dialog and, where something of the row's own is configured, a Reset that removes it after
//! a confirmation; a handler that restarts or resets the router needs the destructive
//! permission, and a USB change is a management change (confirmation, fail-safe timer).
//!
//! Routes (route table: `Read`; every change re-checks its operation's permissions):
//!
//! - `GET /ui/r/{router}/system/device`: the page.
//! - `GET|POST /ui/r/{router}/system/device/{power|led|button|usb}?name=&action=`: the dialog
//!   and the change.
//! - `GET|POST /ui/r/{router}/system/device/{power|led|button|usb}/reset?name=&action=`: the
//!   confirmation and the removal.

mod item;
mod region;

use askama::Template;
use axum::{
    Form, Router,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
    routing::get,
};
use kcc_domain::{RouterCtx, system};
use kcc_i18n::{bundle::tr, keys};

use self::{item::Item, region::Region};
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    markup::Rendered,
    nav::Section,
    page::{Localize as _, Shell},
    page_kit::{
        change::Change,
        confirm::{Ask, Dialog, Resubmit, Words},
        context::{self, Caller},
        family::Family,
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
        request::{Params, missing, rendered, with_query},
        respond::Answer,
        submit::{Formless, Planned, Submission},
    },
    system_pages::{
        shared::unread,
        tabs::{Tab, TabBar},
    },
};

/// The routes of the device page.
pub(crate) fn routes() -> Router<WebState> {
    Router::new()
        .route("/ui/r/{router}/system/device", get(page))
        .route(
            "/ui/r/{router}/system/device/{item}",
            get(dialog).post(change),
        )
        .route(
            "/ui/r/{router}/system/device/{item}/reset",
            get(reset_dialog).post(reset),
        )
}

/// The page.
#[derive(Template)]
#[template(path = "pages/system_device.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// The system tabs.
    tabs: TabBar,
    /// Router profile id.
    router: String,
    /// The maps, when the router answered.
    region: Option<Region>,
    /// Why the router could not be read.
    problem: Option<ReadProblem>,
}

localized!(Page);

/// `GET /ui/r/{router}/system/device`: the maps and the controls the role may use.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    let shell = Caller::new(&headers, &current, &user)
        .shell(&state, Section::System, Some(&router))
        .await;
    let target = match context::target(&state, &user, &router).await {
        Ok(found) => found,
        Err(refusal) => return refusal.page(shell),
    };
    let mut page = Page {
        shell,
        tabs: TabBar::new(router.clone(), Tab::Device),
        router: router.clone(),
        region: None,
        problem: None,
    };
    match target.context(&state).await {
        Ok((facts, domain)) => {
            let controls = Controls::new(user.role(), &router)
                .with_operations(system::DESCRIPTOR.write_ops, Some(facts.catalog()));
            page.region = Some(Region::read(&domain, user.locale(), &router, &controls).await);
        }
        Err(error) => page.problem = Some(error.problem(Family::Changes)),
    }
    errors::render(&page)
}

/// The region of `router` read back after a change.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
async fn refreshed(domain: &RouterCtx, router: &str, user: &CurrentUser) -> Option<Rendered> {
    let controls = Controls::new(user.role(), router)
        .with_operations(system::DESCRIPTOR.write_ops, Some(&domain.catalog));
    rendered(
        &Region::read(domain, user.locale(), router, &controls)
            .await
            .out_of_band(),
    )
}

/// `GET /ui/r/{router}/system/device/{item}?name=&action=`: the dialog.
///
/// # Errors
///
/// Answers 404 for an item the page does not have, the failure in the page's outcome region
/// when what the dialog shows cannot be read, and what the kit answers when the router or
/// the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let item = Item::from_slug(&slug).ok_or_else(missing)?;
    let params = Params::new(query, Vec::new());
    let action = item.operation("").open(&state, &user, &router).await?;
    let domain = action.context().await?;
    match item
        .dialog(&domain, &router, action.locale(), &params)
        .await
    {
        Ok(dialog) => Ok(dialog.show()),
        Err(error) => Err(unread(action, &domain_problem(&error)).await),
    }
}

/// `POST /ui/r/{router}/system/device/{item}?name=&action=`: checks the form, plans it with
/// the system domain and runs it; a management change asks first.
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
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let item = Item::from_slug(&slug).ok_or_else(missing)?;
    let params = Params::new(query, form);
    let action = item
        .operation(params.text("value"))
        .open(&state, &user, &router)
        .await?;
    let live = action.context().await?;
    let form_again = match item.dialog(&live, &router, action.locale(), &params).await {
        Ok(dialog) => dialog.values(&params),
        Err(error) => return Err(unread(action, &domain_problem(&error)).await),
    };
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/system/device/{slug}"),
            &[
                ("name", params.text("name")),
                ("action", params.text("action")),
                ("value", params.text("value")),
                ("enabled", params.text("enabled")),
            ],
        ),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, form_again, resubmit)
        .submit(
            |typed| item.check(typed),
            async |chosen, domain| {
                let operation = chosen.plan(domain).await?;
                let request = system::setting::request(&operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| refreshed(domain, &router, &user).await,
        )
        .await)
}

/// `GET /ui/r/{router}/system/device/{item}/reset?name=&action=`: the confirmation of the
/// removal.
///
/// # Errors
///
/// Answers 404 for an item the page does not have, the failure in the page's outcome region
/// when what the dialog shows cannot be read, and what the kit answers when the router or
/// the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn reset_dialog(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let item = Item::from_slug(&slug).ok_or_else(missing)?;
    let params = Params::new(query, Vec::new());
    let action = item.operation("").open(&state, &user, &router).await?;
    let locale = action.locale();
    let words = Words::new(
        tr(locale, item.title(), None),
        tr(locale, keys::WEB_SYSTEM_OPTIONS_RESET_TEXT, None),
        tr(locale, keys::WEB_SYSTEM_OPTIONS_RESET, None),
    );
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/system/device/{slug}/reset"),
            &[
                ("name", params.text("name")),
                ("action", params.text("action")),
            ],
        ),
        "#page-outcome",
    );
    Ok(Dialog::new(locale, words, resubmit)
        .asking(Ask::Button)
        .show())
}

/// `POST /ui/r/{router}/system/device/{item}/reset?name=&action=`: removes what the row
/// configures.
///
/// # Errors
///
/// Answers 404 for an item the page does not have, and what the kit answers when the router
/// or the permission is missing, or when nothing of the row's own is configured.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn reset(
    State(state): State<WebState>,
    Path((router, slug)): Path<(String, String)>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let item = Item::from_slug(&slug).ok_or_else(missing)?;
    let params = Params::new(query, form);
    let action = item.operation("").open(&state, &user, &router).await?;
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/system/device/{slug}/reset"),
            &[
                ("name", params.text("name")),
                ("action", params.text("action")),
            ],
        ),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, Formless, resubmit)
        .submit(
            |typed| {
                Ok((
                    typed.text("name").to_owned(),
                    typed.text("action").to_owned(),
                ))
            },
            async |(name, press), domain| {
                let operation = item.plan_reset(domain, &name, &press).await?;
                let request = system::setting::request(&operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| refreshed(domain, &router, &user).await,
        )
        .await)
}
