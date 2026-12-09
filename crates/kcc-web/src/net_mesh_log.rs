//! The mesh transition log at `/ui/r/{router}/mesh/log`: clients joining, leaving and moving
//! between access points, oldest first, as the router reports them (a read continued in its
//! session).

use askama::Template;
use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::mesh::{self, log::TransitionEntry};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    net_pages::Tab,
    page::{Localize as _, Shell},
    page_kit::{
        context::{self, Caller},
        family::Family,
        read_failure::{ReadProblem, domain_problem},
    },
    table::{cells::Cell, head::Head, view::TableView},
};

/// The table class of every network table.
const CLASS: &str = "table net-table";

/// The page.
#[derive(Template)]
#[template(path = "pages/net_mesh_log.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// The log, when the router answered.
    table: Option<TableView>,
    /// Whether the router had not finished sending the log when the read was cut off.
    cut: bool,
    /// Why the router could not be read.
    problem: Option<ReadProblem>,
}

localized!(Page);

/// The message `key` in `locale`.
fn said(locale: Locale, key: MessageKey) -> String {
    tr(locale, key, None)
}

/// The log `entries` as a table; an empty log says so.
fn view(entries: &[TransitionEntry], locale: Locale) -> TableView {
    let empty = TableView::new(CLASS);
    if entries.is_empty() {
        return empty.blank("panel__note", said(locale, keys::WEB_MESH_LOG_NONE));
    }
    let mut view = [
        keys::WEB_MESH_LOG_TIME,
        keys::WEB_NETWORK_MAC,
        keys::WEB_MESH_LOG_EVENT,
        keys::WEB_MESH_LOG_ACCESS_POINT,
        keys::WEB_MESH_LOG_BAND,
        keys::WEB_MESH_LOG_FROM,
        keys::WEB_MESH_LOG_SEGMENT,
    ]
    .into_iter()
    .fold(empty, |table, key| {
        table.head(Head::plain(said(locale, key)))
    });
    for entry in entries {
        let event = match (&entry.ap, &entry.left) {
            (Some(_), Some(_)) => keys::WEB_MESH_LOG_MOVED,
            (Some(_), None) => keys::WEB_MESH_LOG_JOINED,
            (None, _) => keys::WEB_MESH_LOG_LEFT,
        };
        let from = entry.left.as_ref().map(|left| {
            let band = left
                .band
                .map_or_else(String::new, |band| format!(" / {band}"));
            format!("{}{band}", left.ap.as_deref().unwrap_or_default())
        });
        let kind = entry
            .roam
            .as_deref()
            .map_or_else(String::new, |roam| format!(" ({roam})"));
        view = view.row(vec![
            Cell::optional(entry.timestamp.clone()),
            Cell::optional(entry.mac.clone()).class("mono"),
            Cell::text(format!("{}{kind}", said(locale, event))),
            Cell::optional(entry.ap.clone()).class("mono"),
            Cell::optional(entry.band.map(|band| band.to_string())).class("numeric"),
            Cell::optional(from).class("mono"),
            Cell::optional(entry.segment.map(|segment| segment.to_string())).class("numeric"),
        ]);
    }
    view
}

/// `GET /ui/r/{router}/mesh/log`: the newest transitions the router keeps.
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
        .shell(&state, Tab::Mesh.section(), Some(&router))
        .await;
    let target = match context::target(&state, &user, &router).await {
        Ok(found) => found,
        Err(refusal) => return refusal.page(shell),
    };
    let locale = user.locale();
    let mut page = Page {
        shell,
        router: router.clone(),
        table: None,
        cut: false,
        problem: None,
    };
    match target.context(&state).await {
        Ok((_, domain)) => match mesh::log::read_log(&domain, mesh::log::DEFAULT_LINES).await {
            Ok(log) => {
                page.cut = log.cut;
                page.table = Some(view(&log.entries, locale));
            }
            Err(error) => {
                tracing::warn!(%error, "mesh log page: router read failed");
                page.problem = Some(domain_problem(&error));
            }
        },
        Err(error) => page.problem = Some(error.problem(Family::Changes)),
    }
    errors::render(&page)
}
