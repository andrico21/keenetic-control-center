//! SIP lines, the `nvox sip <id>` groups: a line is never sent without its password.
//!
//! A SIP line is enabled unless a `disable` line says otherwise, so a line that arrives with its
//! account and domain but without its password would try to register with a credential the
//! provider refuses, again and again. The lines of a group are classified one by one, and the
//! password line can end up not sent (the target's catalog cannot build it, or an operator
//! decision is pending) while the others are. This pass holds every sent line of such a group.

use alloc::collections::BTreeSet;

use kcc_config::{config_text::CliLine, secrets::expanded_words};

use super::{ClassifiedItem, Disposition, reason::Reason};

/// The rule id of a line held for the SIP line it belongs to.
const HELD_RULE: &str = "nvox-line-held";

/// Whether the line classified as `item` is sent to the target.
const fn sent(item: &ClassifiedItem) -> bool {
    matches!(item.disposition, Disposition::Copy | Disposition::Remap)
}

/// Holds every sent line of a SIP line whose password line is in the source and is not sent: the
/// lines are left out, with their reason.
///
/// `lines` and `items` are the flattened source and its classification, in the same order.
pub(super) fn hold_without_password(lines: &[CliLine], items: &mut [ClassifiedItem]) {
    let unsent: BTreeSet<&str> = lines
        .iter()
        .zip(items.iter())
        .filter_map(
            |(line, item)| match expanded_words(&line.tokens).as_slice() {
                ["nvox", "sip", id, "password", ..] if !sent(item) => Some(*id),
                [..] => None,
            },
        )
        .collect();
    if unsent.is_empty() {
        return;
    }
    for (line, item) in lines.iter().zip(items.iter_mut()) {
        if let ["nvox", "sip", id, ..] = expanded_words(&line.tokens).as_slice()
            && unsent.contains(id)
            && sent(item)
        {
            item.disposition = Disposition::SkipHardware;
            HELD_RULE.clone_into(&mut item.rule_id);
            item.reason = Reason::NvoxLineHeld;
            item.after = None;
            item.output = None;
        }
    }
}

/// The rule id of a call filter switch held for the numbers of its list.
const FILTER_HELD_RULE: &str = "nvox-filter-held";

/// The list a call filter line names, and whether the line is the list itself or a switch of it:
/// `enable-blacklist` switches the blacklist, `enable-whitelist` and
/// `enable-whitelist-phonebook` the whitelist.
fn filter_list<'text>(words: &[&'text str]) -> Option<(&'text str, &'static str, bool)> {
    match words {
        ["nvox", "sip", id, "blacklist", ..] => Some((*id, "blacklist", true)),
        ["nvox", "sip", id, "whitelist", ..] => Some((*id, "whitelist", true)),
        ["nvox", "sip", id, "enable-blacklist", ..] => Some((*id, "blacklist", false)),
        [
            "nvox",
            "sip",
            id,
            "enable-whitelist" | "enable-whitelist-phonebook",
            ..,
        ] => Some((*id, "whitelist", false)),
        [..] => None,
    }
}

/// Holds the sent switches of a call filter list whose numbers are not sent.
///
/// A whitelist that is enabled without its numbers would refuse every incoming call, so a list and
/// its switches are sent together or not at all.
///
/// `lines` and `items` are the flattened source and its classification, in the same order.
pub(super) fn hold_filter_switches(lines: &[CliLine], items: &mut [ClassifiedItem]) {
    let unsent: BTreeSet<(&str, &str)> = lines
        .iter()
        .zip(items.iter())
        .filter_map(
            |(line, item)| match filter_list(&expanded_words(&line.tokens)) {
                Some((id, list, true)) if !sent(item) => Some((id, list)),
                Some(_) | None => None,
            },
        )
        .collect();
    if unsent.is_empty() {
        return;
    }
    for (line, item) in lines.iter().zip(items.iter_mut()) {
        if let Some((id, list, false)) = filter_list(&expanded_words(&line.tokens))
            && unsent.contains(&(id, list))
            && sent(item)
        {
            item.disposition = Disposition::SkipHardware;
            FILTER_HELD_RULE.clone_into(&mut item.rule_id);
            item.reason = Reason::NvoxFilterHeld;
            item.after = None;
            item.output = None;
        }
    }
}

/// The rule id of a call filter line whose review says it copies private numbers.
const FILTER_RULE: &str = "copy-nvox-call-filter";

/// Marks every sent `blacklist` and `whitelist` line of a SIP line as private numbers.
///
/// The review then says what the line copies. The line is classified as any other, and left out
/// when the target's catalog has no such command.
///
/// `lines` and `items` are the flattened source and its classification, in the same order.
pub(super) fn mark_private_numbers(lines: &[CliLine], items: &mut [ClassifiedItem]) {
    for (line, item) in lines.iter().zip(items.iter_mut()) {
        if matches!(
            expanded_words(&line.tokens).as_slice(),
            ["nvox", "sip", _, "blacklist" | "whitelist", ..]
        ) && matches!(item.reason, Reason::DefaultCopy)
            && sent(item)
        {
            FILTER_RULE.clone_into(&mut item.rule_id);
            item.reason = Reason::PrivateNumbersCopy;
        }
    }
}
