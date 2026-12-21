//! The keyword filter page at `/ui/r/{router}/filter/keywords`, next to the application filter.
//!
//! It shows the profiles (one keyword group each, with its schedule and switch), the clients and
//! segments they are assigned to and the keyword groups the router lists. A router without the
//! Domain keyword filtering component gets a page that says so and offers nothing. Every change
//! opens a dialog at `/ui/r/{router}/filter/keywords/{op}` (the item it names is in the query),
//! runs through the keyword filter planner and change workflow of the `ntce` domain, and reads
//! the page's region back. A profile is added as a build and a second change, and a failed
//! addition says what it left on the router.
//!
//! Routes (route table: `Read`; every change re-checks its operation's permissions):
//!
//! - `GET /ui/r/{router}/filter/keywords`: the page.
//! - `GET|POST /ui/r/{router}/filter/keywords/{op}`: the dialog and the change (`Write`; a
//!   segment assignment is planned as a management change).

mod add;
mod dialogs;
mod form;
mod handlers;
mod op;
mod page;
mod region;

use axum::{Router, routing::get};
use kcc_domain::{RouterCtx, ntce};

use self::region::KeywordRegion;
use crate::{
    WebState,
    markup::Rendered,
    net_pages::Call,
    page_kit::{gate::Controls, request::rendered},
};

/// The region of the page of `call`, read back from the router of `domain` after a change; a
/// failed read leaves the page's region as it is.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn refreshed(call: Call<'_>, domain: &RouterCtx) -> Option<Rendered> {
    let (user, router) = (call.user(), call.router());
    let controls = Controls::new(user.role(), router)
        .with_operations(ntce::DESCRIPTOR.write_ops, Some(&domain.catalog));
    rendered(
        &KeywordRegion::read(domain, (user.locale(), router), &controls)
            .await
            .inspect_err(|error| tracing::warn!(%error, "keyword filter not read back"))
            .ok()?
            .out_of_band(),
    )
}

/// The page route and the change routes.
pub(crate) fn routes() -> Router<WebState> {
    Router::new()
        .route("/ui/r/{router}/filter/keywords", get(page::page))
        .route(
            "/ui/r/{router}/filter/keywords/{op}",
            get(handlers::dialog).post(handlers::change),
        )
}
