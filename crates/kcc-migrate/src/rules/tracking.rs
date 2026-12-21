//! VRRP tracking objects, `track <kind> <id> ...`, and the attachments of a VRRP group that
//! name them: an object and its attachment are sent together or not at all.
//!
//! The lines are classified one by one, and an object can end up not sent (the interface it
//! watches is not on the target and the operator did not include it) while the attachment
//! naming it is. A group attached to an object the target does not have would be refused by
//! the router, or leave the group without the check it relied on, so this pass holds every
//! sent attachment of such an object.

use alloc::collections::BTreeSet;

use kcc_config::{config_text::CliLine, secrets::expanded_words};

use super::{ClassifiedItem, Disposition, reason::Reason};

/// The rule id of an attachment held for the object it names.
const HELD_RULE: &str = "tracking-attachment-held";

/// Whether the line classified as `item` is sent to the target.
const fn sent(item: &ClassifiedItem) -> bool {
    matches!(item.disposition, Disposition::Copy | Disposition::Remap)
}

/// Holds every sent attachment of a VRRP group whose object is in the source and is not sent:
/// the attachment is left out, with its reason.
///
/// `lines` and `items` are the flattened source and its classification, in the same order.
pub(super) fn hold_attachments(lines: &[CliLine], items: &mut [ClassifiedItem]) {
    let unsent: BTreeSet<&str> = lines
        .iter()
        .zip(items.iter())
        .filter_map(
            |(line, item)| match expanded_words(&line.tokens).as_slice() {
                ["track", _kind, id, ..] if !sent(item) => Some(*id),
                [..] => None,
            },
        )
        .collect();
    if unsent.is_empty() {
        return;
    }
    for (line, item) in lines.iter().zip(items.iter_mut()) {
        if let ["interface", _, "vrrp", "group", _, "track", id, ..] =
            expanded_words(&line.tokens).as_slice()
            && unsent.contains(id)
            && sent(item)
        {
            item.disposition = Disposition::SkipHardware;
            HELD_RULE.clone_into(&mut item.rule_id);
            item.reason = Reason::TrackingHeld;
            item.after = None;
            item.output = None;
        }
    }
}
