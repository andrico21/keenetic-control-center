//! The published web applications of the KeenDNS page: who may reach each from the
//! Internet, and removing one.
//!
//! Every change of what the Internet reaches is a management change: it needs the change's
//! own `Write`, asks first and runs inside the fail-safe timer. A mode is changed in
//! [`super::keendns_mode`].

use askama::Template;
use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use kcc_catalog::Risk;
use kcc_domain::keendns::{
    self,
    access::{self, ProxyEntry},
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use super::{keendns::Viewer, keendns_forms::planned, keendns_mode::mode_key, shared::NoDialog};
use crate::{
    WebState,
    authz::CurrentUser,
    markup::Rendered,
    page::{Localize as _, Shell},
    page_kit::{
        action::Operation,
        confirm::Resubmit,
        context::fragment_shell,
        gate::Controls,
        request::{Params, rendered, with_query},
        respond::Answer,
        submit::Submission,
    },
    table::{
        acts::Act,
        cells::{Cell, Layout},
        head::Head,
        view::TableView,
    },
};

/// Removing an entry, audited as `web.keendns_proxy_remove`.
const REMOVE: Operation = Operation::write(
    &keendns::DESCRIPTOR,
    "proxy_remove",
    "web.keendns_proxy_remove",
);

/// The table class of the system tables.
const CLASS: &str = "table";

/// The published web applications; a change sends the panel again out of band.
#[derive(Template)]
#[template(path = "partials/system_keendns_entries.html")]
pub(crate) struct EntriesPanel {
    /// Locale carrier.
    shell: Shell,
    /// The entries, or the text that there are none.
    table: TableView,
    /// Whether the panel replaces the page's out of band.
    oob: bool,
}

localized!(EntriesPanel);
fragment!(EntriesPanel);

impl EntriesPanel {
    /// The panel of `entries` on `router` for a role holding `controls`.
    pub(crate) fn of(
        router: &str,
        entries: &[ProxyEntry],
        (controls, locale): (&Controls, Locale),
    ) -> Self {
        let said = |key: MessageKey| tr(locale, key, None);
        let mut table = TableView::new(CLASS);
        if entries.is_empty() {
            table = table.blank("panel__note", said(keys::WEB_SYSTEM_KEENDNS_ENTRIES_NONE));
        } else {
            for key in [
                keys::WEB_SYSTEM_KEENDNS_PROXY_NAME,
                keys::WEB_SYSTEM_KEENDNS_ENTRY_ACCESS,
                keys::WEB_SYSTEM_KEENDNS_ENTRY_DESTINATION,
            ] {
                table = table.head(Head::plain(said(key)));
            }
            table = table.head(Head::hidden(said(keys::WEB_ADMIN_ACTIONS)));
            for (index, entry) in entries.iter().enumerate() {
                let id = format!("entry-{}", index.saturating_add(1));
                let mut acts = Vec::new();
                if controls.allows("proxy_access") {
                    acts.push(Act::opens(
                        said(keys::COMMON_EDIT),
                        with_query(
                            &format!("/ui/r/{router}/system/keendns/entry/mode"),
                            &[("name", &entry.name)],
                        ),
                    ));
                }
                if controls.allows("proxy_options") {
                    acts.push(Act::opens(
                        said(keys::WEB_SYSTEM_KEENDNS_ENTRY_OPTIONS),
                        with_query(
                            &format!("/ui/r/{router}/system/keendns/entry/options"),
                            &[("name", &entry.name)],
                        ),
                    ));
                }
                if controls.allows("proxy_remove") {
                    acts.push(
                        Act::sends(
                            said(keys::COMMON_DELETE),
                            with_query(
                                &format!("/ui/r/{router}/system/keendns/entry/remove"),
                                &[("name", &entry.name)],
                            ),
                        )
                        .danger(),
                    );
                }
                let destination = entry.upstream.as_ref().map(|upstream| {
                    format!(
                        "{}://{}:{}",
                        upstream.protocol.as_deref().unwrap_or("?"),
                        upstream.host.as_deref().unwrap_or("?"),
                        upstream.port.as_deref().unwrap_or("?")
                    )
                });
                table = table.row(vec![
                    Cell::text(entry.name.clone()).attr("id", id.clone()).head(),
                    Cell::word(locale, mode_key(entry.mode)),
                    Cell::optional(destination).class("mono"),
                    Cell::acts(Layout::Wrapped("admin-actions"), acts, id),
                ]);
            }
        }
        Self {
            shell: fragment_shell(locale),
            table,
            oob: false,
        }
    }

    /// The panel as an out-of-band replacement of the page's.
    pub(crate) fn out_of_band(self) -> Option<Rendered> {
        rendered(&Self { oob: true, ..self })
    }
}

/// `POST /ui/r/{router}/system/keendns/entry/remove?name=`: removes a published entry; asks
/// first, and an entry the router does not list is refused unsent.
///
/// # Errors
///
/// Answers 404 for a missing name, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let name = params.object("name")?;
    let action = REMOVE.open(&state, &user, &router).await?;
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/system/keendns/entry/remove")),
        "#page-outcome",
    );
    let viewer = Viewer::new(&user, &router);
    Ok(Submission::new(action, &params, NoDialog, resubmit)
        .confirming(Risk::Management)
        .submit(
            |_params| Ok(()),
            async |(), domain| planned(access::plan_entry_removal(domain, name.as_str()).await?),
            async |domain| viewer.refreshed(domain).await,
        )
        .await)
}
