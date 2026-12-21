//! Filter profiles, the `ntce filter profile` and `ip hotspot filter profile` groups: a profile
//! is sent whole or not at all.
//!
//! The lines of a profile are classified one by one, and one of them can end up not sent (the
//! target's catalog cannot build the line that switches it on, the target lacks the keyword
//! filter component, or an operator decision is pending) while the others are. A profile that
//! arrives without some of its lines, or an assignment that names a profile that was not sent,
//! would filter more or less than the source did, so this pass holds every line of the profile,
//! and the assignments of it. A name is a profile of its own family: an application filter
//! profile and a keyword filter profile of one name do not hold each other.

use alloc::collections::BTreeSet;

use kcc_config::{config_text::CliLine, secrets::expanded_words};

use super::{ClassifiedItem, Disposition, reason::Reason};

/// The two families of filter profiles.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Family {
    /// `ntce filter`: the application filter.
    Application,
    /// `ip hotspot filter`: the keyword filter.
    Keyword,
}

impl Family {
    /// The rule id of a line held for the profile it belongs to.
    const fn rule(self) -> &'static str {
        match self {
            Self::Application => "ntce-profile-held",
            Self::Keyword => "keyword-profile-held",
        }
    }

    /// The reason a line is held.
    const fn reason(self) -> Reason {
        match self {
            Self::Application => Reason::NtceProfileHeld,
            Self::Keyword => Reason::KeywordProfileHeld,
        }
    }
}

/// Whether the line classified as `item` is sent to the target.
const fn sent(item: &ClassifiedItem) -> bool {
    matches!(item.disposition, Disposition::Copy | Disposition::Remap)
}

/// The profile a line belongs to or assigns: the name of `<family> profile <name> ...`, or the
/// profile of `<family> assign host|interface <who> <profile>`.
fn profile_of<'words>(words: &'words [&str]) -> Option<(Family, &'words str)> {
    match words {
        ["ntce", "filter", "profile", name, ..] => Some((Family::Application, *name)),
        [
            "ntce",
            "filter",
            "assign",
            "host" | "interface",
            _who,
            profile,
        ] => Some((Family::Application, *profile)),
        ["ip", "hotspot", "filter", "profile", name, ..] => Some((Family::Keyword, *name)),
        [
            "ip",
            "hotspot",
            "filter",
            "assign",
            "host" | "interface",
            _who,
            profile,
        ] => Some((Family::Keyword, *profile)),
        [..] => None,
    }
}

/// Holds every sent line of a profile one of whose own lines is not sent, and every sent
/// assignment of it: the lines are left out, with their reason.
///
/// `lines` and `items` are the flattened source and its classification, in the same order.
pub(super) fn hold_incomplete(lines: &[CliLine], items: &mut [ClassifiedItem]) {
    let incomplete: BTreeSet<(Family, &str)> = lines
        .iter()
        .zip(items.iter())
        .filter_map(|(line, item)| {
            let words = expanded_words(&line.tokens);
            match words.as_slice() {
                ["ntce", "filter", "profile", name, ..] if !sent(item) => {
                    Some((Family::Application, *name))
                }
                ["ip", "hotspot", "filter", "profile", name, ..] if !sent(item) => {
                    Some((Family::Keyword, *name))
                }
                [..] => None,
            }
        })
        .collect();
    if incomplete.is_empty() {
        return;
    }
    for (line, item) in lines.iter().zip(items.iter_mut()) {
        let words = expanded_words(&line.tokens);
        if let Some((family, name)) = profile_of(&words)
            && incomplete.contains(&(family, name))
            && sent(item)
        {
            item.disposition = Disposition::SkipHardware;
            family.rule().clone_into(&mut item.rule_id);
            item.reason = family.reason();
            item.after = None;
            item.output = None;
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code asserts on fixed positions of a source it just parsed"
)]
mod tests {
    use core::error::Error;

    use kcc_config::config_text::{flatten, parse};

    use super::{ClassifiedItem, Disposition, Reason, hold_incomplete};
    use crate::rules::item;

    /// A profile of each family, an assignment of each and a profile of the keyword family under
    /// a name the application family also uses.
    const SOURCE: &str = "ntce filter profile shared type deny\n\
        ip hotspot filter profile shared object-group words-1\n\
        ip hotspot filter profile shared enable\n\
        ip hotspot filter assign host 02:00:00:00:54:01 shared\n\
        ip hotspot filter assign interface Bridge0 shared\n\
        ip hotspot filter profile other object-group words-1\n\
        ip hotspot filter assign host 02:00:00:00:54:02 other\n";

    /// A profile with a line that is not sent is held whole with its assignments, under the reason
    /// of its own family; the application profile of the same name and another profile stay.
    #[test]
    fn a_keyword_profile_with_an_unsent_line_is_held_whole_and_alone() -> Result<(), Box<dyn Error>>
    {
        let lines = flatten(&parse(SOURCE)?);
        let mut items: Vec<ClassifiedItem> = lines
            .iter()
            .enumerate()
            .map(|(index, line)| {
                let disposition = if index == 2 {
                    Disposition::Unsupported
                } else {
                    Disposition::Copy
                };
                item(
                    index,
                    line,
                    line.to_string(),
                    disposition,
                    "copy",
                    Reason::DefaultCopy,
                    None,
                    None,
                )
            })
            .collect();

        hold_incomplete(&lines, &mut items);

        let held: Vec<usize> = items
            .iter()
            .enumerate()
            .filter(|(_, item)| item.rule_id == "keyword-profile-held")
            .map(|(index, _item)| index)
            .collect();
        assert_eq!(held, [1, 3, 4]);
        assert_eq!(items[1].reason, Reason::KeywordProfileHeld);
        assert_eq!(items[1].disposition, Disposition::SkipHardware);
        for kept in [0, 5, 6] {
            assert!(items[kept].disposition == Disposition::Copy, "line {kept}");
        }
        Ok(())
    }
}
