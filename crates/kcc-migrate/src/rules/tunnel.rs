//! Tunnel connections, the `interface PPTP<n>`, `L2TP<n>`, `SSTP<n>`, `OpenVPN<n>`, `IPIP<n>`,
//! `Gre<n>`, `EoIP<n>` and `IPv6in4<n>` groups: a connection is sent whole or not at all.
//!
//! The lines of a group are classified one by one, and a secret line (the server, a PPP
//! connection's password or a tunnel's far end) can end up not sent (the target's catalog cannot
//! build it, or an operator decision is pending) while the others are. A connection that arrives
//! without its server or password would be brought up to nowhere, again and again, so this pass
//! holds every sent line of such a group.

use alloc::collections::BTreeSet;

use kcc_config::{
    config_text::{CliLine, Token},
    secrets::expanded_words,
};
use kcc_domain::vpn_clients::tunnel::TunnelKind;

use super::{ClassifiedItem, Disposition, reason::Reason};

/// The rule id of a line held for the connection it belongs to.
const HELD_RULE: &str = "tunnel-connection-held";

/// Whether the line classified as `item` is sent to the target.
const fn sent(item: &ClassifiedItem) -> bool {
    matches!(item.disposition, Disposition::Copy | Disposition::Remap)
}

/// Whether `id` names a tunnel connection.
fn is_connection(id: &str) -> bool {
    TunnelKind::ALL.iter().any(|kind| kind.names(id))
}

/// Holds every sent line of a connection whose server, password or far end is in the source
/// and is not sent: the lines are left out, with their reason.
///
/// `lines` and `items` are the flattened source and its classification, in the same order.
pub(super) fn hold_without_secrets(lines: &[CliLine], items: &mut [ClassifiedItem]) {
    let unsent: BTreeSet<&str> = lines
        .iter()
        .zip(items.iter())
        .filter_map(
            |(line, item)| match expanded_words(&line.tokens).as_slice() {
                ["interface", id, "peer" | "tunnel" | "authentication", ..]
                    if !sent(item) && is_connection(id) && holds_secret(&line.tokens) =>
                {
                    Some(*id)
                }
                [..] => None,
            },
        )
        .collect();
    if unsent.is_empty() {
        return;
    }
    for (line, item) in lines.iter().zip(items.iter_mut()) {
        if let ["interface", id, ..] = expanded_words(&line.tokens).as_slice()
            && unsent.contains(id)
            && sent(item)
        {
            item.disposition = Disposition::SkipHardware;
            HELD_RULE.clone_into(&mut item.rule_id);
            item.reason = Reason::TunnelHeld;
            item.after = None;
            item.output = None;
        }
    }
}

/// Whether `tokens` is a line of a connection's secret: its server (`peer`), its far end
/// (`tunnel destination`) or its password (`authentication password`).
fn holds_secret(tokens: &[Token]) -> bool {
    matches!(
        expanded_words(tokens).as_slice(),
        ["interface", _, "peer", ..]
            | ["interface", _, "tunnel", "destination", ..]
            | ["interface", _, "authentication", "password", ..]
    )
}
