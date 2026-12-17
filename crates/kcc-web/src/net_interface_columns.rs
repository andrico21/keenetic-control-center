//! The bridge-member and WireGuard-status cells of the interfaces table.
//!
//! Read only: names, link flags, peer counts, the freshest handshake and transfer totals of
//! `show interface`. No key is shown.

use fluent_bundle::FluentArgs;
use kcc_domain::interfaces::columns::{BridgeMembers, NEVER, WireGuardColumn};
use kcc_i18n::{bundle::tr, format, keys, locale::Locale};

use crate::table::cells::Cell;

/// The members of a bridge, one per line, a member whose link is down marked, the members
/// beyond the cut counted; an empty cell for an interface that is not a bridge.
pub(crate) fn members(locale: Locale, found: Option<&BridgeMembers>) -> Cell {
    let Some(bridge) = found else {
        return Cell::optional(None);
    };
    let mut lines: Vec<String> = bridge
        .listed
        .iter()
        .map(|member| {
            if member.link == Some(false) {
                format!(
                    "{} ({})",
                    member.name,
                    tr(locale, keys::DOMAINS_INTERFACE_DOWN, None)
                )
            } else {
                member.name.clone()
            }
        })
        .collect();
    if bridge.more > 0 {
        let mut args = FluentArgs::new();
        args.set(
            "count",
            format::integer(locale, u64::try_from(bridge.more).unwrap_or(u64::MAX)),
        );
        lines.push(tr(locale, keys::WEB_NETWORK_MEMBERS_MORE, Some(&args)));
    }
    Cell::codes(locale, lines, keys::WEB_DNS_NONE)
}

/// A WireGuard connection's status word (an empty cell for any other interface), peers online, freshest handshake and totals.
pub(crate) fn wireguard(locale: Locale, found: Option<&WireGuardColumn>) -> Cell {
    let Some(status) = found else {
        return Cell::optional(None);
    };
    let count = |value: usize| format::integer(locale, u64::try_from(value).unwrap_or(u64::MAX));
    let mut peers = FluentArgs::new();
    peers.set("current", count(status.online));
    peers.set("total", count(status.peers));
    let mut lines: Vec<String> = status.status.iter().cloned().collect();
    lines.push(tr(locale, keys::WEB_NETWORK_WIREGUARD_PEERS, Some(&peers)));
    lines.extend(status.handshake.map(|seconds| {
        if seconds >= NEVER {
            tr(locale, keys::WEB_VPN_HANDSHAKE_NEVER, None)
        } else {
            let mut args = FluentArgs::new();
            args.set("value", format::duration(locale, seconds));
            tr(locale, keys::WEB_VPN_HANDSHAKE_AGO, Some(&args))
        }
    }));
    let mut traffic = FluentArgs::new();
    traffic.set("first", format::bytes(locale, status.received));
    traffic.set("last", format::bytes(locale, status.sent));
    lines.push(tr(locale, keys::WEB_CLIENTS_TRAFFIC_VALUE, Some(&traffic)));
    Cell::codes(locale, lines, keys::WEB_DNS_NONE).plain()
}
