//! The Wireless ISP table of the Wi-Fi page: the stations of the router's radios, what each
//! is connected to, and the actions the role may take on them.
//!
//! A station's password is shown as set or not set, never as a value. The WPS status is read
//! when its dialog opens, not for every station of the page.

use askama::Template;
use axum::{
    extract::{Path, Query, State},
    response::Response,
};
use kcc_domain::wifi::{self, uplink::Uplink};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use crate::{
    WebState,
    authz::CurrentUser,
    net_change::{Subject, reader, unusable},
    net_settings::{Fact, SettingsDialog},
    page::{Localize as _, Shell},
    page_kit::{
        context::fragment_shell,
        gate::Controls,
        read_failure::domain_problem,
        request::{Params, missing, with_query},
        respond::Answer,
    },
    table::{
        acts::Act,
        cells::{Cell, Layout},
        head::Head,
        piece::Piece,
        view::TableView,
    },
};

/// The table class of every Wi-Fi table.
const CLASS: &str = "table net-table";

/// The message `key` in `locale`.
fn said(locale: Locale, key: MessageKey) -> String {
    tr(locale, key, None)
}

/// Whether the station is connected, in `locale`.
fn connected_text(locale: Locale, connected: bool) -> String {
    said(
        locale,
        if connected {
            keys::COMMON_YES
        } else {
            keys::COMMON_NO
        },
    )
}

/// Whether a password is set, in `locale`.
fn password_text(locale: Locale, set: bool) -> String {
    said(
        locale,
        if set {
            keys::WEB_INTERNET_SET
        } else {
            keys::WEB_INTERNET_NOT_SET
        },
    )
}

/// The Wireless ISP section of the Wi-Fi page: its title and the stations' table.
#[derive(Template)]
#[template(path = "partials/net_wifi_uplinks.html")]
pub(crate) struct UplinkSection {
    /// Locale carrier.
    shell: Shell,
    /// The stations.
    table: TableView,
}

localized!(UplinkSection);
fragment!(UplinkSection);

impl UplinkSection {
    /// The section of the stations on `router`, with the actions `controls` allow.
    pub(crate) fn new(
        router: &str,
        uplinks: &[Uplink],
        (controls, locale): (&Controls, Locale),
    ) -> Self {
        Self {
            shell: fragment_shell(locale),
            table: uplinks_view(router, uplinks, (controls, locale)),
        }
    }
}

/// The stations on `router` with, where `controls` allow it, Forget and the WPS actions.
pub(crate) fn uplinks_view(
    router: &str,
    uplinks: &[Uplink],
    (controls, locale): (&Controls, Locale),
) -> TableView {
    let mut view = TableView::new(CLASS).nested();
    for key in [
        keys::WEB_WIFI_UPLINK_STATION,
        keys::WEB_WIFI_UPLINK_NETWORK,
        keys::WEB_WIFI_SECURITY,
        keys::WEB_WIFI_PSK,
        keys::WEB_WIFI_UPLINK_CONNECTED,
    ] {
        view = view.head(Head::plain(said(locale, key)));
    }
    view = view.head(Head::hidden(said(locale, keys::WEB_ADMIN_ACTIONS)));
    for (index, uplink) in uplinks.iter().enumerate() {
        let id = format!("uplink-{}", index.saturating_add(1));
        let of = |route: &str| {
            with_query(
                &format!("/ui/r/{router}/wifi/{route}"),
                &[("name", uplink.id.as_str())],
            )
        };
        let mut acts = vec![Act::opens(
            said(locale, keys::WEB_WIFI_UPLINK_WPS_STATUS),
            of("uplink-wps-status"),
        )];
        if controls.allows("uplink_wps") {
            acts.push(Act::sends(
                said(locale, keys::WEB_WIFI_UPLINK_WPS_START),
                of("uplink-wps"),
            ));
        }
        if controls.allows("uplink_forget") && uplink.is_configured() {
            acts.push(Act::opens(
                said(locale, keys::WEB_WIFI_UPLINK_FORGET),
                of("uplink-forget"),
            ));
        }
        let security = (!uplink.security.is_empty()).then(|| uplink.security.join(", "));
        view = view.row(vec![
            Cell::of(vec![Piece::span("mono", uplink.id.clone())])
                .attr("id", id.clone())
                .head(),
            Cell::reported(locale, uplink.ssid.clone()),
            Cell::reported(locale, security),
            Cell::text(password_text(locale, uplink.password_set)),
            Cell::reported(
                locale,
                uplink.connected.map(|yes| connected_text(locale, yes)),
            ),
            Cell::acts(Layout::Wrapped("admin-actions"), acts, id),
        ]);
    }
    view
}

/// `GET /ui/r/{router}/wifi/uplink-wps-status?name=`: the WPS status of a station.
///
/// # Errors
///
/// Answers 404 for a missing name or a station the router does not list, and the failure in
/// the page's outcome region when the router cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn wps_status(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let name = Params::new(query, Vec::new()).object("name")?;
    let (_facts, domain) = reader(&state, &user, &router).await?;
    let locale = user.locale();
    let status = match wifi::uplink::wps_status(&domain, name.as_str()).await {
        Ok(found) => found,
        Err(kcc_domain::DomainError::ItemAbsent) => return Err(missing()),
        Err(error) => return Err(unusable(locale, &domain_problem(&error))),
    };
    let subject = Subject::new(&router, &name, locale);
    let facts = vec![Fact::new(
        "uplink-wps-state",
        subject.text(keys::WEB_WIFI_UPLINK_WPS_STATE),
        status.status,
    )];
    Ok(SettingsDialog::new(
        fragment_shell(locale),
        subject.title(keys::WEB_WIFI_UPLINK_WPS_TITLE),
        facts,
    )
    .show())
}
