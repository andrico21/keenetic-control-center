//! Wi-Fi networks, the `mws wlan` groups: a network is never sent enabled without its
//! password.
//!
//! The lines of a group are classified one by one, and the password line can end up not sent
//! (the target's catalog cannot build it, or the target holds another password the operator
//! has not decided about) while the `enable` line is. This pass holds the `enable` line then.

use alloc::collections::BTreeSet;

use kcc_config::{config_text::CliLine, secrets::expanded_words};

use super::{ClassifiedItem, Disposition, reason::Reason};

/// The rule id of an `enable` line held for the password of its network.
const HELD_RULE: &str = "wifi-password-held";

/// Whether the line classified as `item` is sent to the target.
const fn sent(item: &ClassifiedItem) -> bool {
    matches!(item.disposition, Disposition::Copy | Disposition::Remap)
}

/// Holds the `enable` line of every network whose password line is in the source and is not
/// sent: the `enable` line is left out, with its reason.
///
/// `lines` and `items` are the flattened source and its classification, in the same order.
pub(super) fn hold_without_password(lines: &[CliLine], items: &mut [ClassifiedItem]) {
    let unsent: BTreeSet<&str> = lines
        .iter()
        .zip(items.iter())
        .filter_map(
            |(line, item)| match expanded_words(&line.tokens).as_slice() {
                ["mws", "wlan", id, "wpa", "psk", ..] if !sent(item) => Some(*id),
                [..] => None,
            },
        )
        .collect();
    if unsent.is_empty() {
        return;
    }
    for (line, item) in lines.iter().zip(items.iter_mut()) {
        if let ["mws", "wlan", id, "enable"] = expanded_words(&line.tokens).as_slice()
            && unsent.contains(id)
            && sent(item)
        {
            item.disposition = Disposition::SkipHardware;
            HELD_RULE.clone_into(&mut item.rule_id);
            item.reason = Reason::WifiPasswordHeld;
            item.after = None;
            item.output = None;
        }
    }
}
