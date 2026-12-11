//! The applications page at `/ui/r/{router}/apps`: file sharing and media.
//!
//! The page shows the SMB server with its shares, `WebDAV`, the DLNA server with its directories, the
//! torrent client, `udpxy` and the printers, each only when the router has it, and the router's
//! users that may use file sharing. Every change opens a dialog at `/ui/r/{router}/apps/{op}` (the
//! item it names is in the query), runs through the `applications` domain's planner and change
//! workflow, and reads the page's region back. A change that opens files to more of the network is
//! a management change, confirmed and run under the router's recovery timer.
//!
//! Routes (route table: `Read`; every change re-checks its operation's permissions):
//!
//! - `GET /ui/r/{router}/apps`: the page.
//! - `GET|POST /ui/r/{router}/apps/{op}`: the dialog and the change (`Write`).

mod dialogs;
mod form;
mod handlers;
mod labels;
mod op;
mod page;
mod region;
mod sections;

use axum::{Router, routing::get};
use kcc_domain::{RouterCtx, applications};

use self::region::AppsRegion;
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
        .with_operations(applications::DESCRIPTOR.write_ops, Some(&domain.catalog));
    rendered(
        &AppsRegion::read(domain, (user.locale(), router), &controls)
            .await
            .inspect_err(|error| tracing::warn!(%error, "applications not read back"))
            .ok()?
            .out_of_band(),
    )
}

/// The page route and the change routes.
pub(crate) fn routes() -> Router<WebState> {
    Router::new()
        .route("/ui/r/{router}/apps", get(page::page))
        .route(
            "/ui/r/{router}/apps/{op}",
            get(handlers::dialog).post(handlers::change),
        )
}
