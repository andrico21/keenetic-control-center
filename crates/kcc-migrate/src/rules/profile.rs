//! Application filter profiles, the `ntce filter profile` groups: a profile is sent whole or
//! not at all.
//!
//! The lines of a profile are classified one by one, and one of them can end up not sent (the
//! target's catalog cannot build the line that switches it on, or an operator decision is
//! pending) while the others are. A profile that arrives without some of its rules, or an
//! assignment that names a profile that was not sent, would filter more or less than the
//! source did, so this pass holds every line of the profile, and the assignments of it.

use alloc::collections::BTreeSet;

use kcc_config::{config_text::CliLine, secrets::expanded_words};

use super::{ClassifiedItem, Disposition, reason::Reason};

/// The rule id of a line held for the profile it belongs to.
const HELD_RULE: &str = "ntce-profile-held";

/// Whether the line classified as `item` is sent to the target.
const fn sent(item: &ClassifiedItem) -> bool {
    matches!(item.disposition, Disposition::Copy | Disposition::Remap)
}

/// The profile a line belongs to or assigns: the name of `ntce filter profile <name> ...`, or the
/// profile of `ntce filter assign host|interface <who> <profile>`.
fn profile_of<'words>(words: &'words [&str]) -> Option<&'words str> {
    match words {
        ["ntce", "filter", "profile", name, ..] => Some(*name),
        [
            "ntce",
            "filter",
            "assign",
            "host" | "interface",
            _who,
            profile,
        ] => Some(*profile),
        [..] => None,
    }
}

/// Holds every sent line of a profile one of whose own lines is not sent, and every sent
/// assignment of it: the lines are left out, with their reason.
///
/// `lines` and `items` are the flattened source and its classification, in the same order.
pub(super) fn hold_incomplete(lines: &[CliLine], items: &mut [ClassifiedItem]) {
    let incomplete: BTreeSet<&str> = lines
        .iter()
        .zip(items.iter())
        .filter_map(|(line, item)| {
            let words = expanded_words(&line.tokens);
            match words.as_slice() {
                ["ntce", "filter", "profile", name, ..] if !sent(item) => Some(*name),
                [..] => None,
            }
        })
        .collect();
    if incomplete.is_empty() {
        return;
    }
    for (line, item) in lines.iter().zip(items.iter_mut()) {
        let words = expanded_words(&line.tokens);
        if profile_of(&words).is_some_and(|name| incomplete.contains(name)) && sent(item) {
            item.disposition = Disposition::SkipHardware;
            HELD_RULE.clone_into(&mut item.rule_id);
            item.reason = Reason::NtceProfileHeld;
            item.after = None;
            item.output = None;
        }
    }
}
