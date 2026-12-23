//! Brute-force protection and the configuration backup at `/ui/r/{router}/system/security`
//! (KeeneticOS 5.2).
//!
//! Each login service (the web interface, SSH, Telnet, FTP, the VPN server) has a lockout
//! policy: after a number of failed sign-ins within an observation window the source is
//! locked out for a duration. A policy decides who may keep trying to sign in to the router,
//! so every change of it, its removal included, is a management change: it asks first and
//! runs under the recovery timer. The backup panel shows whether a backup password is set
//! (never the password), sets and clears it, writes the encrypted backup image to a new file
//! on user storage and, while a restored configuration waits, discards it or applies it (the
//! router restarts, so the router name is typed). Firmware before 5.2 has neither: the page
//! says so.
//!
//! Routes (route table: `Read`; every change re-checks its operation's permissions):
//!
//! - `GET /ui/r/{router}/system/security`: the page.
//! - `GET|POST /ui/r/{router}/system/security/lockout?service=`: the dialog and the change.
//! - `GET|POST /ui/r/{router}/system/security/lockout/reset?service=`: the confirmation and
//!   the return to the router's default policy.
//! - `GET|POST /ui/r/{router}/system/security/backup/password`, `POST .../password/clear`:
//!   the backup password (`secret_pages`).
//! - `GET|POST /ui/r/{router}/system/security/backup/image`: the image's new file.
//! - `POST /ui/r/{router}/system/security/backup/discard` and `.../commit`: a restored
//!   configuration's discard and its confirmed application (`Destructive`).

mod backup;
mod connections;
mod item;
mod region;
mod reset;

use askama::Template;
use axum::{
    Form, Router,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
    routing::{get, post},
};
use kcc_domain::{RouterCtx, system};
use kcc_i18n::keys;

use self::region::Region;
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    markup::Rendered,
    nav::Section,
    page::{Localize as _, Shell},
    page_kit::{
        change::Change,
        confirm::Resubmit,
        context::{self, Caller},
        family::Family,
        gate::Controls,
        read_failure::ReadProblem,
        request::{Params, missing, rendered, with_query},
        respond::Answer,
        submit::{Planned, Submission},
    },
    system_pages::tabs::{Tab, TabBar},
};

/// The routes of the security page.
pub(crate) fn routes() -> Router<WebState> {
    Router::new()
        .route("/ui/r/{router}/system/security", get(page))
        .route(
            "/ui/r/{router}/system/security/lockout",
            get(dialog).post(change),
        )
        .route(
            "/ui/r/{router}/system/security/lockout/reset",
            get(reset::dialog).post(reset::change),
        )
        .route(
            "/ui/r/{router}/system/security/backup/image",
            get(backup::image_dialog).post(backup::image),
        )
        .route(
            "/ui/r/{router}/system/security/backup/discard",
            post(backup::discard),
        )
        .route(
            "/ui/r/{router}/system/security/backup/commit",
            post(backup::commit),
        )
}

/// The page.
#[derive(Template)]
#[template(path = "pages/system_security.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// The system tabs.
    tabs: TabBar,
    /// Router profile id.
    router: String,
    /// The region, when the router answered.
    region: Option<Region>,
    /// Why the router could not be read.
    problem: Option<ReadProblem>,
}

localized!(Page);

/// `GET /ui/r/{router}/system/security`: the policies, the backup and the controls the role
/// may use.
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
        tabs: TabBar::new(router.clone(), Tab::Security),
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
pub(crate) async fn refreshed(
    domain: &RouterCtx,
    router: &str,
    user: &CurrentUser,
) -> Option<Rendered> {
    let controls = Controls::new(user.role(), router)
        .with_operations(system::DESCRIPTOR.write_ops, Some(&domain.catalog));
    rendered(
        &Region::read(domain, user.locale(), router, &controls)
            .await
            .out_of_band(),
    )
}

/// `GET /ui/r/{router}/system/security/lockout?service=`: the dialog with the current policy.
///
/// # Errors
///
/// Answers 404 for a service the page does not have, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, Vec::new());
    let service = item::service(&params).ok_or_else(missing)?;
    let action = item::operation(service)
        .open(&state, &user, &router)
        .await?;
    let domain = action.context().await?;
    Ok(item::dialog(&domain, &router, action.locale(), service)
        .await
        .show())
}

/// `POST /ui/r/{router}/system/security/lockout`: checks the form, plans it with the system
/// domain and runs it; a management change asks first.
///
/// # Errors
///
/// Answers the dialog with its field error (422) when a number is invalid, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn change(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let service = item::service(&params).ok_or_else(missing)?;
    let action = item::operation(service)
        .open(&state, &user, &router)
        .await?;
    let again = item::again(
        &router,
        action.locale(),
        service,
        [
            params.text("threshold").to_owned(),
            params.text("duration").to_owned(),
            params.text("observation_window").to_owned(),
        ],
    );
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/system/security/lockout"),
            &[
                ("service", service.slug()),
                ("threshold", params.text("threshold")),
                ("duration", params.text("duration")),
                ("observation_window", params.text("observation_window")),
            ],
        ),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, again, resubmit)
        .submit(
            item::check,
            async |chosen, domain| {
                let operation = item::plan(domain, chosen).await?;
                let request = system::setting::request(&operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| refreshed(domain, &router, &user).await,
        )
        .await)
}
