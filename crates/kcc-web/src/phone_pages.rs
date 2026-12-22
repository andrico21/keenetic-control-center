//! The telephony pages: the phone station at `/ui/r/{router}/phone`, the phone lines at
//! `/ui/r/{router}/phone/lines` and the call history at `/ui/r/{router}/phone/history`.
//!
//! The station shows the DECT base, its handsets, parallel calls, timers, the phone book's and the
//! call history's settings; the lines page shows the SIP lines with their accounts, forwarding and
//! dial rules, the settings they share and the phone ports. Each option is one row of the
//! domain's table with the changes the router's catalog and the role allow; a password is only
//! ever set or not set. Every change opens a dialog at `/ui/r/{router}/nvox/{op}` (the option and
//! item are in the query), runs through the `nvox` domain's planner and change workflow, and reads
//! the page's region back. The history page reads one bounded page of private rows.
//!
//! Routes (route table: `Read`; every change re-checks its operation's permissions):
//!
//! - `GET /ui/r/{router}/phone`, `/phone/lines` and `/phone/history`: the pages.
//! - `GET|POST /ui/r/{router}/nvox/{op}`: the dialog and the change (`Write`; clearing the call
//!   history needs `Destructive` and the router's name typed; the DECT PIN is a management
//!   change).

mod filter;
mod filter_form;
mod form;
mod handlers;
mod history;
mod op;
mod pages;
mod region;
mod view;
mod wrap;

use axum::{Router, routing::get};
use kcc_domain::{RouterCtx, nvox};

use self::{history::HistoryRegion, region::Region};
use crate::{
    WebState,
    markup::Rendered,
    net_pages::{Call, Tab},
    page_kit::{gate::Controls, request::rendered},
};

/// The region of the page of `call`, read back from the router of `domain` after a change; a
/// failed read leaves the page's region as it is.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn refreshed(call: Call<'_>, domain: &RouterCtx) -> Option<Rendered> {
    let (user, router) = (call.user(), call.router());
    let controls = Controls::new(user.role(), router)
        .with_operations(nvox::DESCRIPTOR.write_ops, Some(&domain.catalog));
    let shown = (user.locale(), router);
    match call.tab() {
        Tab::Phone | Tab::PhoneLines => rendered(
            &Region::read(domain, shown, &controls, call.tab())
                .await
                .inspect_err(|error| tracing::warn!(%error, "telephony page not read back"))
                .ok()?
                .out_of_band(),
        ),
        Tab::PhoneHistory => rendered(
            &HistoryRegion::read(domain, shown, &controls, (0, 0))
                .await
                .inspect_err(|error| tracing::warn!(%error, "call history not read back"))
                .ok()?
                .out_of_band(),
        ),
        Tab::Interfaces
        | Tab::Internet
        | Tab::Wifi
        | Tab::WifiAcl
        | Tab::Mesh
        | Tab::Qos
        | Tab::AppFilter
        | Tab::KeywordFilter
        | Tab::Apps => None,
    }
}

/// The page routes and the change routes.
pub(crate) fn routes() -> Router<WebState> {
    Router::new()
        .route("/ui/r/{router}/phone", get(pages::station))
        .route("/ui/r/{router}/phone/lines", get(pages::lines))
        .route("/ui/r/{router}/phone/history", get(pages::history))
        .route(
            "/ui/r/{router}/nvox/{op}",
            get(handlers::dialog).post(handlers::change),
        )
}
