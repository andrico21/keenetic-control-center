//! A Wi-Fi uplink, the `interface <radio>/WifiStation<n>` group: a connection is sent whole or
//! not at all.
//!
//! The lines of a group are classified one by one, and the password line can end up not sent
//! (the target's password differs and waits for the operator, or the target's catalog cannot
//! build it) while the network name and the `up` line are. A station that arrives up without
//! its password would join the provider's network badly and again and again, so this pass
//! holds every sent line of such a group.

use alloc::collections::BTreeSet;

use kcc_config::{config_text::CliLine, secrets::expanded_words};

use super::{ClassifiedItem, Disposition, reason::Reason};

/// The rule id of a line held for the connection it belongs to.
const HELD_RULE: &str = "uplink-connection-held";

/// The type word a station's last name word starts with.
const STATION: &str = "WifiStation";

/// Whether the line classified as `item` is sent to the target.
const fn sent(item: &ClassifiedItem) -> bool {
    matches!(item.disposition, Disposition::Copy | Disposition::Remap)
}

/// Whether `id` names a station: its last path word starts with the type word.
fn is_station(id: &str) -> bool {
    id.rsplit('/')
        .next()
        .is_some_and(|word| word.starts_with(STATION))
}

/// Holds every sent line of a station whose password is in the source and is not sent: the
/// lines are left out, with their reason.
///
/// `lines` and `items` are the flattened source and its classification, in the same order.
pub(super) fn hold_without_password(lines: &[CliLine], items: &mut [ClassifiedItem]) {
    let unsent: BTreeSet<&str> = lines
        .iter()
        .zip(items.iter())
        .filter_map(
            |(line, item)| match expanded_words(&line.tokens).as_slice() {
                ["interface", id, "authentication", "wpa-psk", ..]
                    if !sent(item) && is_station(id) =>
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
            item.reason = Reason::UplinkHeld;
            item.after = None;
            item.output = None;
        }
    }
}
