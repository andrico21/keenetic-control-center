//! The VPN connections tab: the connections table with the actions the role may use,
//! credentials included (write-only dialogs).

use kcc_domain::vpn_clients::{VpnClientStatus, VpnClientType};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};

use super::{
    check,
    flow::Viewer,
    listing::{Line, Listing, table_view},
    region::Region,
    vpn_read::{details, is_up, type_label},
};
use crate::{
    page_kit::request::with_query,
    secret_pages::vpn_credential::Kind,
    table::{
        Direction, Sort,
        acts::Act,
        cells::{Cell, Pill},
        rows::Table,
    },
};

/// The connections table.
#[derive(Debug, Clone, Copy)]
struct Connections;

impl Listing for Connections {
    const COLUMNS: &'static [&'static str] = &["name", "type", "state", "details"];
    const LABELS: &'static [MessageKey] = &[
        keys::WEB_VPN_NAME,
        keys::WEB_VPN_TYPE,
        keys::WEB_VPN_STATE,
        keys::WEB_VPN_DETAILS,
    ];
    const DEFAULT: Sort = Sort::new("name", Direction::Ascending);

    fn name(&self) -> MessageKey {
        keys::WEB_VPN_TAB_CONNECTIONS
    }

    fn empty(&self) -> MessageKey {
        keys::WEB_VPN_CONNECTIONS_EMPTY
    }
}

/// The state pill of a connection or a server.
pub(crate) fn state(locale: Locale, up: Option<bool>) -> Cell {
    match up {
        Some(true) => Cell::pill(locale, Pill::On, keys::COMMON_ENABLED),
        Some(false) => Cell::pill(locale, Pill::Off, keys::COMMON_DISABLED),
        None => Cell::missing(locale, keys::COMMON_UNKNOWN),
    }
}

/// The connections tab: every client connection with its type, state and details.
pub(crate) fn connections(clients: &[VpnClientStatus], viewer: &Viewer) -> (Region, Vec<Act>) {
    let locale = viewer.locale();
    let lines = clients
        .iter()
        .map(|client| {
            let up = is_up(client);
            let mut line = Line::new(vec![
                Cell::code(client.id.clone()),
                Cell::word(locale, type_label(client.client_type)),
                state(locale, up),
                Cell::codes(locale, details(client, locale), keys::WEB_DNS_NONE).plain(),
            ]);
            let named = [("tunnel", client.id.as_str())];
            if viewer.allows("enabled") {
                let (label, next) = if up == Some(true) {
                    (keys::WEB_VPN_DISABLE, "off")
                } else {
                    (keys::WEB_VPN_ENABLE, "on")
                };
                let fields = vec![("tunnel", client.id.clone()), ("enabled", next.to_owned())];
                line = line.with(Act::post(locale, label, (viewer.href("vpn/state"), fields)));
            }
            if client.client_type == VpnClientType::WireGuard
                && let Some(name) = check::tunnel(&client.id)
            {
                let href = viewer.href(&format!("vpn/peers/{name}"));
                line = line.with(Act::link(locale, keys::WEB_VPN_PEERS, href));
            }
            for (kind, object) in Kind::offered(client) {
                if viewer.allows(kind.write()) {
                    let pairs = [("kind", kind.slug()), ("name", object.as_str())];
                    let href = viewer.href(&with_query("vpn/credential", &pairs));
                    line = line.with(Act::open(locale, kind.action(), href));
                }
            }
            if viewer.allows("delete") {
                let href = viewer.href(&with_query("vpn/delete", &named));
                line = line.with(Act::open(locale, keys::COMMON_DELETE, href).danger());
            }
            line
        })
        .collect();
    let table = Table::new(lines, viewer.query(), viewer.href("vpn"));
    let actions = if viewer.allows("create") {
        vec![
            Act::open(locale, keys::WEB_VPN_IMPORT, viewer.href("vpn/form/import")).primary(),
            Act::open(locale, keys::WEB_VPN_CREATE, viewer.href("vpn/form/create")).secondary(),
        ]
    } else {
        Vec::new()
    };
    let region = Region::new(locale).table(table_view(&Connections, &table, locale));
    (region, actions)
}
