//! A WireGuard connection's peers: the router's side, then each peer.
//!
//! A public key is shown whole; a secret key is shown as set or not set. A peer's edit link
//! carries its key and what the dialog shows of it.

use fluent_bundle::FluentArgs;
use kcc_domain::vpn_clients::{KeyState, VpnClientStatus, WireGuardPeerStatus};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    format, keys,
    locale::Locale,
};

use super::{
    flow::Viewer,
    listing::{Line, Listing, table_view},
    region::{Panel, Region},
    vpn_read::{allowed, endpoint, said},
    vpn_tabs::state,
};
use crate::{
    page_kit::request::with_query,
    table::{Direction, Sort, acts::Act, cells::Cell, rows::Table},
};

/// The `last-handshake` a router reports for a peer it never shook hands with.
const NEVER: u64 = 0x7fff_ffff;

/// The peers table of one WireGuard connection.
#[derive(Debug, Clone, Copy)]
struct Peers;

impl Listing for Peers {
    const COLUMNS: &'static [&'static str] = &[
        "key",
        "name",
        "state",
        "endpoint",
        "allowed",
        "keepalive",
        "handshake",
        "traffic",
        "preshared",
    ];
    const LABELS: &'static [MessageKey] = &[
        keys::WEB_VPN_PUBLIC_KEY,
        keys::WEB_VPN_NAME,
        keys::WEB_VPN_STATE,
        keys::WEB_VPN_ENDPOINT,
        keys::WEB_VPN_ALLOWED,
        keys::WEB_VPN_KEEPALIVE,
        keys::WEB_VPN_HANDSHAKE,
        keys::WEB_CLIENTS_COL_TRAFFIC,
        keys::WEB_VPN_PRESHARED,
    ];
    const DEFAULT: Sort = Sort::new("key", Direction::Ascending);

    fn name(&self) -> MessageKey {
        keys::WEB_VPN_PEERS
    }

    fn empty(&self) -> MessageKey {
        keys::WEB_VPN_PEERS_EMPTY
    }
}

/// Set or not set, for a secret whose value is never shown.
fn presence(locale: Locale, present: bool) -> Cell {
    let key = if present {
        keys::WEB_VPN_SECRET_SET
    } else {
        keys::WEB_VPN_SECRET_UNSET
    };
    Cell::word(locale, key)
}

/// A value the router did not report.
fn none(locale: Locale) -> Cell {
    Cell::missing(locale, keys::WEB_DNS_NONE)
}

/// How long ago the peer last shook hands, or never.
fn handshake(locale: Locale, seconds: Option<u64>) -> Cell {
    match seconds {
        None => none(locale),
        Some(NEVER..) => Cell::word(locale, keys::WEB_VPN_HANDSHAKE_NEVER),
        Some(ago) => Cell::text(said(
            locale,
            keys::WEB_VPN_HANDSHAKE_AGO,
            ("value", format::duration(locale, ago)),
        )),
    }
}

/// Bytes received from and sent to the peer.
fn traffic(locale: Locale, peer: &WireGuardPeerStatus) -> Cell {
    let Some((received, sent)) = peer.rxbytes.zip(peer.txbytes) else {
        return none(locale);
    };
    let mut args = FluentArgs::new();
    args.set("first", format::bytes(locale, received));
    args.set("last", format::bytes(locale, sent));
    Cell::text(tr(locale, keys::WEB_CLIENTS_TRAFFIC_VALUE, Some(&args)))
}

/// The name of a peer: its comment, else its description, when either is not empty.
fn named(peer: &WireGuardPeerStatus) -> Option<&str> {
    [&peer.comment, &peer.description]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .find(|text| !text.is_empty())
}

/// The row of the peer `peer`, listed under its public key `key`.
fn row(locale: Locale, key: &str, peer: &WireGuardPeerStatus) -> Line<Peers> {
    let seconds = peer
        .keepalive_interval
        .as_deref()
        .unwrap_or_default()
        .first();
    Line::new(vec![
        Cell::code(key.to_owned()),
        named(peer).map_or_else(|| none(locale), |name| Cell::text(name.to_owned())),
        state(locale, peer.enabled),
        endpoint(peer).map_or_else(|| none(locale), Cell::code),
        Cell::codes(locale, allowed(peer), keys::WEB_DNS_NONE),
        seconds.map_or_else(|| none(locale), |count| Cell::text(count.clone())),
        handshake(locale, peer.last_handshake),
        traffic(locale, peer),
        presence(
            locale,
            peer.preshared_key.as_ref().is_some_and(KeyState::present),
        ),
    ])
}

/// The peers of the WireGuard connection `client`: the router's side, then each peer.
pub(crate) fn peers(client: &VpnClientStatus, viewer: &Viewer) -> (Region, Vec<Act>) {
    let locale = viewer.locale();
    let wireguard = client.wireguard.clone().unwrap_or_default();
    let edits = viewer.allows("wireguard_peer");
    let lines = wireguard
        .peers
        .iter()
        .map(|(key, peer)| {
            let line = row(locale, key, peer);
            if !edits {
                return line;
            }
            let shown_endpoint = endpoint(peer).unwrap_or_default();
            let keepalive = peer.keepalive_interval.as_deref().unwrap_or_default();
            let held = allowed(peer).join(", ");
            let pairs = [
                ("tunnel", client.id.as_str()),
                ("peer", key.as_str()),
                ("endpoint", shown_endpoint.as_str()),
                ("allowed", held.as_str()),
                ("keepalive", keepalive.first().map_or("", String::as_str)),
            ];
            let removal = [("tunnel", client.id.as_str()), ("peer", key.as_str())];
            line.with(Act::open(
                locale,
                keys::COMMON_EDIT,
                viewer.href(&with_query("vpn/form/peer", &pairs)),
            ))
            .with(
                Act::opens(
                    tr(locale, keys::WEB_ROUTING_REMOVE, None),
                    viewer.href(&with_query("vpn/peer/remove", &removal)),
                )
                .danger(),
            )
        })
        .collect();
    let table = Table::new(
        lines,
        viewer.query(),
        viewer.href(&format!("vpn/peers/{}", client.id)),
    );
    let private = wireguard
        .private_key
        .as_ref()
        .is_some_and(KeyState::present);
    let mut side = Panel::new(locale, "vpn-side", keys::WEB_VPN_ROUTER_SIDE)
        .note(tr(locale, keys::WEB_VPN_PEERS_NOTE, None))
        .row(
            (locale, keys::WEB_VPN_ROUTER_KEY),
            wireguard.public_key,
            None,
        )
        .row((locale, keys::WEB_VPN_PORT), wireguard.listen_port, None)
        .row(
            (locale, keys::WEB_VPN_PRIVATE_KEY),
            Some(tr(
                locale,
                if private {
                    keys::WEB_VPN_SECRET_SET
                } else {
                    keys::WEB_VPN_SECRET_UNSET
                },
                None,
            )),
            None,
        );
    if viewer.reveals() {
        let href = viewer.href(&format!("vpn/peers/{}/reveal", client.id));
        side = side.act(Act::reveals(tr(locale, keys::WEB_VPN_REVEAL, None), href));
    }
    let actions = edits
        .then(|| {
            let href = viewer.href(&with_query("vpn/form/peer", &[("tunnel", &client.id)]));
            Act::open(locale, keys::WEB_VPN_PEER_ADD, href).primary()
        })
        .into_iter()
        .collect();
    let region = Region::new(locale)
        .panel(side)
        .table(table_view(&Peers, &table, locale));
    (region, actions)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use kcc_domain::vpn_clients::WireGuardPeerStatus;
    use serde_json::json;

    use super::named;

    /// Todo 32: an empty comment does not hide the description.
    #[test]
    fn an_empty_comment_leaves_the_description_as_the_name() {
        let peer = |comment, description| -> WireGuardPeerStatus {
            serde_json::from_value(json!({"comment": comment, "description": description}))
                .unwrap_or_default()
        };
        assert_eq!(named(&peer("a", "b")), Some("a"));
        assert_eq!(named(&peer("", "b")), Some("b"));
        assert_eq!(named(&peer("", "")), None);
    }
}
