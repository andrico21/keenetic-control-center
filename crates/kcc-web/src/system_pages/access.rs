//! File permissions at `/ui/r/{router}/system/storage/access`: the rows of who may read or
//! write which folder, with Set permission and Remove where the role may run them.
//!
//! The rows are configuration (`access <directory> <user> <mode>`): a change is applied on the
//! router now and kept at the next save.

use askama::Template;
use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use kcc_domain::storage::{
    self,
    access::{AccessMode, AccessRow, read_access},
};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};

use super::{
    shared::Visit,
    tables::said,
    tabs::{Tab, TabBar},
};
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    page::{Localize as _, Shell},
    page_kit::{
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
        request::with_query,
    },
    table::{
        acts::Act,
        cells::{Cell, Layout},
        head::Head,
        piece::Piece,
        view::TableView,
    },
};

/// The page.
#[derive(Template)]
#[template(path = "pages/system_access.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// The system tabs.
    tabs: TabBar,
    /// Router profile id.
    router: String,
    /// Why the rows could not be read.
    problem: Option<ReadProblem>,
    /// Where the Set permission dialog is, when the role may set one.
    set: Option<String>,
    /// The rows.
    table: Option<TableView>,
}

localized!(Page);

/// The word of a mode the router names.
pub(super) fn mode_label(word: &str) -> Option<MessageKey> {
    Some(match AccessMode::parse(word)? {
        AccessMode::Forbidden => keys::WEB_ACCESS_MODE_FORBIDDEN,
        AccessMode::Inherited => keys::WEB_ACCESS_MODE_INHERITED,
        AccessMode::Read => keys::WEB_ACCESS_MODE_READ,
        AccessMode::ReadWrite => keys::WEB_ACCESS_MODE_READ_WRITE,
        AccessMode::Write | _ => keys::WEB_ACCESS_MODE_WRITE,
    })
}

/// The rows of the permission table, each with Remove where `remove` is set.
fn table(rows: &[AccessRow], remove: bool, (router, locale): (&str, Locale)) -> TableView {
    let mut view = TableView::new("table").nested();
    if rows.is_empty() {
        return view.blank("panel__note", said(locale, keys::WEB_ACCESS_EMPTY));
    }
    for key in [
        keys::WEB_ACCESS_DIRECTORY,
        keys::WEB_ACCESS_USER,
        keys::WEB_ACCESS_MODE,
    ] {
        view = view.head(Head::plain(said(locale, key)));
    }
    if remove {
        view = view.head(Head::hidden(said(locale, keys::WEB_SYSTEM_ACTIONS)));
    }
    for (index, row) in rows.iter().enumerate() {
        let id = format!("access-{}", index.saturating_add(1));
        let mode = mode_label(&row.mode).map_or_else(|| row.mode.clone(), |key| said(locale, key));
        let mut cells = vec![
            Cell::of(vec![Piece::span("mono", row.directory.clone())])
                .attr("id", id.clone())
                .head(),
            Cell::text(row.user.clone()),
            Cell::text(mode),
        ];
        if remove {
            let href = with_query(
                &format!("/ui/r/{router}/system/storage/access/remove"),
                &[("directory", &row.directory), ("user", &row.user)],
            );
            let acts = vec![Act::opens(said(locale, keys::WEB_FILES_REMOVE), href).danger()];
            cells.push(Cell::acts(Layout::Wrapped("admin-actions"), acts, id));
        }
        view = view.row(cells);
    }
    view
}

/// `GET /ui/r/{router}/system/storage/access`: the permission rows and the controls the
/// role may use.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    let (shell, reading) = match Visit::new(&headers, &current, &user)
        .open(&state, &router)
        .await
    {
        Ok(opened) => opened,
        Err(refusal) => return refusal.into_response(),
    };
    let mut page = Page {
        shell,
        tabs: TabBar::new(router.clone(), Tab::Storage),
        router: router.clone(),
        problem: None,
        set: None,
        table: None,
    };
    match reading {
        Ok((facts, domain)) => {
            let controls = Controls::new(user.role(), &router)
                .with_operations(storage::DESCRIPTOR.write_ops, Some(facts.catalog()));
            page.set = controls
                .allows("access_set")
                .then(|| format!("/ui/r/{router}/system/storage/access/set"));
            match read_access(&domain).await {
                Ok(rows) => {
                    page.table = Some(table(
                        &rows,
                        controls.allows("access_remove"),
                        (&router, user.locale()),
                    ));
                }
                Err(error) => {
                    tracing::warn!(%error, "router file permissions could not be read");
                    page.problem = Some(domain_problem(&error));
                }
            }
        }
        Err(message) => page.problem = Some(message),
    }
    errors::render(&page)
}
