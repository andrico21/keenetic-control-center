//! The DNS tabs: the panels and the table each shows, and the page actions the role may
//! use there.

use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};

use super::{
    dns_entry_tabs, dns_filtering,
    dns_read::{DnsState, Entry},
    dns_servers::{self, Protocol},
    flow::Viewer,
    listing::{Line, Listing, table_view},
    region::Region,
    screen::Tab,
};
use crate::{
    page_kit::request::with_query,
    table::{Direction, Sort, acts::Act, cells::Cell, rows::Table},
};

/// The servers table.
#[derive(Debug, Clone, Copy)]
struct Servers;

impl Listing for Servers {
    const COLUMNS: &'static [&'static str] = &["server", "protocol", "options"];
    const LABELS: &'static [MessageKey] = &[
        keys::WEB_DNS_SERVER,
        keys::WEB_DNS_PROTOCOL,
        keys::WEB_DNS_OPTIONS,
    ];
    const DEFAULT: Sort = Sort::new("protocol", Direction::Ascending);

    fn name(&self) -> MessageKey {
        keys::WEB_DNS_TAB_SERVERS
    }

    fn empty(&self) -> MessageKey {
        keys::WEB_DNS_SERVERS_EMPTY
    }
}

/// The region of the DNS `tab` and the page actions `viewer` may use.
pub(crate) fn tab(state: &DnsState, tab: Tab, viewer: &Viewer) -> (Region, Vec<Act>) {
    match tab {
        Tab::Servers => servers(state, viewer),
        Tab::Filtering => dns_filtering::filtering(state, viewer),
        Tab::Records => dns_entry_tabs::records(state, viewer),
        Tab::Lists => dns_entry_tabs::lists(state, viewer),
        Tab::Routes => dns_entry_tabs::routes(state, viewer),
        Tab::Connections | Tab::Tunnels | Tab::VpnServers => {
            (Region::new(viewer.locale()), Vec::new())
        }
    }
}

/// The dialog `form` of the router as a primary page action.
pub(crate) fn dialog(viewer: &Viewer, label: MessageKey, form: &str) -> Act {
    Act::open(
        viewer.locale(),
        label,
        viewer.href(&format!("dns/form/{form}")),
    )
    .primary()
}

/// The text of value `index` of `entry`, or "none".
pub(crate) fn value(locale: Locale, entry: &Entry, index: usize) -> Cell {
    entry.value(index).map_or_else(
        || Cell::missing(locale, keys::WEB_DNS_NONE),
        |text| Cell::code(text.to_owned()),
    )
}

/// The servers tab: each server with Remove when the role may change its protocol.
fn servers(state: &DnsState, viewer: &Viewer) -> (Region, Vec<Act>) {
    let locale = viewer.locale();
    let lines = dns_servers::servers(state)
        .into_iter()
        .map(|server| {
            let label = match server.protocol() {
                Protocol::Tls => keys::WEB_DNS_PROTOCOL_TLS,
                Protocol::Https => keys::WEB_DNS_PROTOCOL_HTTPS,
                Protocol::Plain => keys::WEB_DNS_PROTOCOL_PLAIN,
            };
            let line = Line::new(vec![
                Cell::code(server.key().server().to_owned()),
                Cell::word(locale, label),
                server.options().map_or_else(
                    || Cell::missing(locale, keys::WEB_DNS_NONE),
                    |options| Cell::code(options.to_owned()),
                ),
            ]);
            if viewer.allows(server.key().operation()) {
                let pairs = server.key().pairs();
                let borrowed: Vec<(&str, &str)> = pairs
                    .iter()
                    .map(|(name, value)| (*name, value.as_str()))
                    .collect();
                let href = viewer.href(&with_query("dns/server/remove", &borrowed));
                line.with(Act::open(locale, keys::WEB_DNS_SERVER_REMOVE, href).danger())
            } else {
                line
            }
        })
        .collect();
    let table = Table::new(lines, viewer.query(), viewer.href("dns"));
    let adds = ["name_server", "tls_upstream", "https_upstream"]
        .iter()
        .any(|name| viewer.allows(name));
    let actions = adds
        .then(|| dialog(viewer, keys::WEB_DNS_SERVER_ADD, "server"))
        .into_iter()
        .collect();
    let region = Region::new(locale).table(table_view(&Servers, &table, locale));
    (region, actions)
}
