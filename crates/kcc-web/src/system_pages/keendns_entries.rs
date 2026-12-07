//! The published web applications of the KeenDNS page: who may reach each from the
//! Internet, and removing one.
//!
//! Every change of what the Internet reaches is a management change: it needs the change's
//! own `Write`, asks first and runs inside the fail-safe timer.

use askama::Template;
use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use kcc_catalog::Risk;
use kcc_domain::keendns::{
    self,
    access::{self, AccessMode, ProxyEntry},
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};
use kcc_rci::ObjectName;

use super::{keendns::Viewer, keendns_forms::planned, shared::NoDialog};
use crate::{
    WebState,
    authz::CurrentUser,
    markup::Rendered,
    page::{Localize as _, Shell},
    page_kit::{
        action::Operation,
        confirm::Resubmit,
        context::fragment_shell,
        form::{Choice, FormDialog, Input},
        gate::Controls,
        request::{Params, rendered, with_query},
        respond::Answer,
        submit::{Invalid, Submission},
    },
    table::{
        acts::Act,
        cells::{Cell, Layout},
        head::Head,
        view::TableView,
    },
};

/// Changing who may reach an entry, audited as `web.keendns_access_mode`.
const MODE: Operation = Operation::write(
    &keendns::DESCRIPTOR,
    "proxy_access",
    "web.keendns_access_mode",
);

/// Removing an entry, audited as `web.keendns_proxy_remove`.
const REMOVE: Operation =
    Operation::write(&keendns::DESCRIPTOR, "proxy", "web.keendns_proxy_remove");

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
                if controls.allows("proxy") {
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

/// The label of an access mode.
const fn mode_key(mode: AccessMode) -> MessageKey {
    match mode {
        AccessMode::Unrestricted => keys::WEB_SYSTEM_KEENDNS_ACCESS_UNRESTRICTED,
        AccessMode::PasswordProtected => keys::WEB_SYSTEM_KEENDNS_ACCESS_PASSWORD,
        AccessMode::None | _ => keys::WEB_SYSTEM_KEENDNS_ACCESS_NONE,
    }
}

/// The dialog that chooses the mode of the entry `name`, `chosen` selected.
fn mode_dialog(router: &str, name: &ObjectName, locale: Locale, chosen: &str) -> FormDialog {
    let choices = [
        AccessMode::None,
        AccessMode::Unrestricted,
        AccessMode::PasswordProtected,
    ]
    .into_iter()
    .map(|mode| Choice::word(locale, mode.name(), mode_key(mode)))
    .collect();
    FormDialog::network(
        locale,
        tr(locale, keys::WEB_SYSTEM_KEENDNS_ENTRY_MODE_TITLE, None),
        with_query(
            &format!("/ui/r/{router}/system/keendns/entry/mode"),
            &[("name", name.as_str())],
        ),
    )
    .with_input(
        Input::new(
            "mode",
            keys::WEB_SYSTEM_KEENDNS_ENTRY_ACCESS,
            chosen.to_owned(),
        )
        .select(choices)
        .help(keys::WEB_SYSTEM_KEENDNS_ENTRY_MODE_HELP),
    )
}

/// `GET /ui/r/{router}/system/keendns/entry/mode?name=`: the dialog.
///
/// # Errors
///
/// Answers 404 for a missing name, and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn mode_form(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let action = MODE.open(&state, &user, &router).await?;
    Ok(mode_dialog(&router, &name, action.locale(), "").show())
}

/// `POST /ui/r/{router}/system/keendns/entry/mode?name=`: sets the entry's mode; asks
/// first, and an entry the router does not list is refused unsent.
///
/// # Errors
///
/// Answers the dialog with its error (422) for a mode the page does not offer, and what
/// the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn mode(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let name = params.object("name")?;
    let action = MODE.open(&state, &user, &router).await?;
    let dialog =
        mode_dialog(&router, &name, action.locale(), params.text("mode")).refusing_at("mode");
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/system/keendns/entry/mode")),
        "#page-outcome",
    );
    let viewer = Viewer::new(&user, &router);
    Ok(Submission::new(action, &params, dialog, resubmit)
        .confirming(Risk::Management)
        .submit(
            |typed| {
                AccessMode::from_name(typed.text("mode"))
                    .ok_or_else(|| Invalid::at("mode", keys::WEB_SYSTEM_KEENDNS_ENTRY_MODE_ERROR))
            },
            async |chosen, domain| {
                planned(access::plan_access(domain, name.as_str(), chosen).await?)
            },
            async |domain| viewer.refreshed(domain).await,
        )
        .await)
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
