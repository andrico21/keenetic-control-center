//! The tunnel connections tab: PPTP, L2TP, SSTP and OpenVPN connections and IPIP, GRE, `EoIP` and
//! IPv6-in-IPv4 tunnels, with what the role may do with each.
//!
//! The server or far end and the password are shown only as set or not set.

use kcc_domain::vpn_clients::tunnel::{Tunnel, TunnelKind};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};

use super::{
    flow::Viewer,
    listing::{Line, Listing, table_view},
    region::Region,
    vpn_tabs::state,
};
use crate::{
    page_kit::request::with_query,
    table::{
        Direction, Sort,
        acts::Act,
        cells::{Cell, Pill},
        rows::Table,
    },
};

/// The tunnel connections table.
#[derive(Debug, Clone, Copy)]
struct Tunnels;

impl Listing for Tunnels {
    const COLUMNS: &'static [&'static str] = &["name", "kind", "state", "login", "secrets"];
    const LABELS: &'static [MessageKey] = &[
        keys::WEB_VPN_NAME,
        keys::WEB_VPN_TYPE,
        keys::WEB_VPN_STATE,
        keys::WEB_VPN_TUNNEL_LOGIN,
        keys::WEB_VPN_TUNNEL_SECRETS,
    ];
    const DEFAULT: Sort = Sort::new("name", Direction::Ascending);

    fn name(&self) -> MessageKey {
        keys::WEB_VPN_TAB_TUNNELS
    }

    fn empty(&self) -> MessageKey {
        keys::WEB_VPN_TUNNELS_EMPTY
    }
}

/// The label of a connection's kind.
const fn kind_label(kind: TunnelKind) -> MessageKey {
    match kind {
        TunnelKind::Pptp => keys::WEB_VPN_TUNNEL_KIND_PPTP,
        TunnelKind::L2tp => keys::WEB_VPN_TUNNEL_KIND_L2TP,
        TunnelKind::Sstp => keys::WEB_VPN_TUNNEL_KIND_SSTP,
        TunnelKind::OpenVpn => keys::WEB_VPN_TUNNEL_KIND_OPENVPN,
        TunnelKind::WireGuard => keys::WEB_VPN_TUNNEL_KIND_WIREGUARD,
        TunnelKind::Ipip => keys::WEB_VPN_TUNNEL_KIND_IPIP,
        TunnelKind::Gre => keys::WEB_VPN_TUNNEL_KIND_GRE,
        TunnelKind::Eoip => keys::WEB_VPN_TUNNEL_KIND_EOIP,
        TunnelKind::Ipv6In4 => keys::WEB_VPN_TUNNEL_KIND_IPV6IN4,
        _ => keys::COMMON_UNKNOWN,
    }
}

/// A pill saying whether a secret is set, never what it is.
fn secret(locale: Locale, set: bool) -> Cell {
    if set {
        Cell::pill(locale, Pill::On, keys::WEB_INTERNET_SET)
    } else {
        Cell::pill(locale, Pill::Off, keys::WEB_INTERNET_NOT_SET)
    }
}

/// The tunnels tab: every connection with its kind, state, login and whether its server and
/// password are set.
pub(crate) fn tunnels(rows: &[Tunnel], viewer: &Viewer) -> (Region, Vec<Act>) {
    let locale = viewer.locale();
    let lines = rows
        .iter()
        .map(|row| {
            let mut line = Line::new(vec![
                Cell::code(row.id.clone()),
                Cell::word(locale, kind_label(row.kind)),
                state(locale, Some(row.up)),
                Cell::optional(row.login.clone()),
                secret(
                    locale,
                    row.peer_set && (row.password_set || !row.kind.is_ppp()),
                ),
            ]);
            if viewer.allows("tunnel_switch") {
                let (label, next) = if row.up {
                    (keys::WEB_VPN_DISABLE, "off")
                } else {
                    (keys::WEB_VPN_ENABLE, "on")
                };
                let fields = vec![("tunnel", row.id.clone()), ("enabled", next.to_owned())];
                line = line.with(Act::post(
                    locale,
                    label,
                    (viewer.href("vpn/tunnel/state"), fields),
                ));
            }
            if viewer.allows("tunnel_remove") {
                let href = viewer.href(&with_query(
                    "vpn/tunnel/remove",
                    &[("tunnel", row.id.as_str())],
                ));
                line = line.with(Act::open(locale, keys::COMMON_DELETE, href).danger());
            }
            line
        })
        .collect();
    let table = Table::new(lines, viewer.query(), viewer.href("vpn/tunnels"));
    let actions = if viewer.allows("tunnel_add") {
        vec![
            Act::open(
                locale,
                keys::WEB_VPN_TUNNEL_ADD,
                viewer.href("vpn/tunnel/add"),
            )
            .primary(),
        ]
    } else {
        Vec::new()
    };
    let region = Region::new(locale).table(table_view(&Tunnels, &table, locale));
    (region, actions)
}
