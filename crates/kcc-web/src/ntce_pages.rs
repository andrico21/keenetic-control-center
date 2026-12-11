//! The `IntelliQoS` page at `/ui/r/{router}/qos` and the application filter page at
//! `/ui/r/{router}/filter/applications`.
//!
//! `IntelliQoS` shows the switch, the priority of each traffic category, the analyser's switches,
//! the upstream rate limits and the traffic monitor (one page of clients at a time). The
//! application filter shows the profiles and the clients and segments they are assigned to.
//! Every change opens a dialog at `/ui/r/{router}/ntce/{op}` (the item it names is in the
//! query), runs through the `ntce` domain's planner and change workflow, and reads the page's
//! region back. A profile is added as a build and a second change, and a failed addition says
//! what it left on the router.
//!
//! Routes (route table: `Read`; every change re-checks its operation's permissions):
//!
//! - `GET /ui/r/{router}/qos` and `GET /ui/r/{router}/filter/applications`: the pages.
//! - `GET|POST /ui/r/{router}/ntce/{op}`: the dialog and the change (`Write`; a segment
//!   assignment and an upstream limit are planned as management changes).

mod dialogs;
mod filter_page;
mod form;
mod handlers;
mod op;
mod profile_add;
mod qos_page;
mod region_filter;
mod region_qos;

use axum::{Router, routing::get};
use kcc_domain::{RouterCtx, ntce};

use self::{region_filter::FilterRegion, region_qos::QosRegion};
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
        .with_operations(ntce::DESCRIPTOR.write_ops, Some(&domain.catalog));
    let shown = (user.locale(), router);
    match call.tab() {
        Tab::Qos => rendered(
            &QosRegion::read(domain, shown, &controls, 0)
                .await
                .inspect_err(|error| tracing::warn!(%error, "IntelliQoS not read back"))
                .ok()?
                .out_of_band(),
        ),
        Tab::AppFilter => rendered(
            &FilterRegion::read(domain, shown, &controls)
                .await
                .inspect_err(|error| tracing::warn!(%error, "application filter not read back"))
                .ok()?
                .out_of_band(),
        ),
        Tab::Interfaces | Tab::Internet | Tab::Wifi | Tab::WifiAcl | Tab::Mesh | Tab::Apps => None,
        Tab::Interfaces
        | Tab::Internet
        | Tab::Wifi
        | Tab::WifiAcl
        | Tab::Mesh
        | Tab::Phone
        | Tab::PhoneLines
        | Tab::PhoneHistory => None,
    }
}

/// The page routes and the change routes.
pub(crate) fn routes() -> Router<WebState> {
    Router::new()
        .route("/ui/r/{router}/qos", get(qos_page::page))
        .route("/ui/r/{router}/filter/applications", get(filter_page::page))
        .route(
            "/ui/r/{router}/ntce/{op}",
            get(handlers::dialog).post(handlers::change),
        )
}
