//! Choosing the lines to ask after a node was answered: its child keywords, and one
//! argument slot filled with a syntactically valid sample.

use alloc::collections::{BTreeMap, BTreeSet};
use core::mem::take;

use super::wire::{Reply, is_safe_line};

/// One word of a line: what is sent, and how the node key spells it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Piece {
    /// The word sent to the router: a keyword, or a sample for an argument slot.
    pub word: String,
    /// The key spelling: the keyword, or `{slot}` / `{slot}~Type` for an argument.
    pub label: String,
}

impl Piece {
    /// A keyword.
    pub(super) fn keyword(word: &str) -> Self {
        Self {
            word: word.to_owned(),
            label: word.to_owned(),
        }
    }
}

/// Longest line the walk builds, in words.
pub(super) const MAX_WORDS: usize = 14;

/// The names of the argument slots a hint requires before any optional or alternative part.
fn required_slots(hint: &str) -> Vec<&str> {
    let head = hint.split(['[', '(', '|']).next().unwrap_or_default();
    head.split('{')
        .skip(1)
        .filter_map(|part| part.split_once('}').map(|(name, _rest)| name))
        .collect()
}

/// A sample that is syntactically valid for a slot of this name; no real value.
fn sample(slot: &str) -> &'static str {
    let name = slot.to_ascii_lowercase();
    if name.contains("mac") {
        "02:00:00:00:00:01"
    } else if matches!(name.as_str(), "mask" | "netmask") {
        "255.255.255.0"
    } else if matches!(
        name.trim_end_matches(|ch: char| ch.is_ascii_digit()),
        "address"
            | "ip"
            | "gateway"
            | "network"
            | "host"
            | "server"
            | "dns"
            | "peer"
            | "remote"
            | "local"
            | "source"
            | "destination"
            | "subnet"
            | "prefix"
            | "prefix6"
    ) {
        "192.0.2.1"
    } else if [
        "number", "index", "port", "metric", "timeout", "priority", "seconds", "time", "value",
        "count", "size", "vlan", "rate", "limit", "level", "delay", "period", "interval", "speed",
        "mtu", "ttl", "distance", "length", "bits",
    ]
    .iter()
    .any(|part| name.contains(part))
    {
        "1"
    } else {
        "x"
    }
}

/// The object type of an interface instance: the letters that start each path component
/// (`WifiMaster0/AccessPoint1` is `WifiMaster/AccessPoint`).
fn type_group(name: &str) -> String {
    name.split('/')
        .map(|part| {
            let letters = part
                .chars()
                .take_while(char::is_ascii_alphabetic)
                .collect::<String>();
            if letters.is_empty() {
                "?".to_owned()
            } else {
                letters
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether a group name is an interface-type word: capitalised components.
fn is_type_word(group: &str) -> bool {
    group.split('/').all(|part| {
        part == "?"
            || (part.len() >= 3
                && part
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_ascii_uppercase())
                && part.chars().all(|ch| ch.is_ascii_alphanumeric()))
    })
}

/// One representative per interface type when the slot is an interface name, else the
/// first usable choice. The type travels in the key; the name stays in the checkpoint.
fn representatives(choices: &[String], interface: bool) -> Vec<(String, String)> {
    let safe = choices
        .iter()
        .map(|choice| choice.trim())
        .filter(|choice| !choice.is_empty() && is_safe_line(choice) && !choice.contains(' '))
        .collect::<Vec<_>>();
    let pick = |names: &[&str]| {
        names
            .iter()
            .find(|name| name.chars().any(|ch| ch.is_ascii_digit()))
            .or_else(|| names.first())
            .map(|name| (*name).to_owned())
    };
    if interface {
        let mut groups = BTreeMap::<String, Vec<&str>>::new();
        for name in &safe {
            groups.entry(type_group(name)).or_default().push(name);
        }
        let typed = groups
            .iter()
            .filter(|(group, names)| {
                is_type_word(group)
                    && names
                        .iter()
                        .any(|name| name.chars().any(|ch| ch.is_ascii_digit()))
            })
            .filter_map(|(group, names)| Some((group.clone(), pick(names)?)))
            .take(30)
            .collect::<Vec<_>>();
        if typed.len() >= 3 {
            return typed;
        }
    }
    pick(&safe)
        .map(|name| (String::new(), name))
        .into_iter()
        .collect()
}

/// The plain words of a hint outside its `{placeholders}`.
pub(super) fn hint_words(hint: &str) -> BTreeSet<String> {
    let mut words = BTreeSet::new();
    let mut word = String::new();
    let mut inside = false;
    for ch in hint.chars() {
        let part = !inside && (ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'));
        if part {
            word.push(ch);
            continue;
        }
        if !word.is_empty() {
            let _inserted = words.insert(take(&mut word));
        }
        match ch {
            '{' => inside = true,
            '}' => inside = false,
            _ => {}
        }
    }
    if !word.is_empty() {
        let _inserted = words.insert(word);
    }
    words
}

/// Whether `word` is a command keyword: lowercase letters, digits and `-`.
fn is_command_word(word: &str) -> bool {
    word.chars()
        .next()
        .is_some_and(|ch| ch.is_ascii_lowercase())
        && word
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
}

/// The lines to ask next after `reply` answered `pending`: one per child keyword, and the
/// next argument slot filled with a choice (one per interface type) or a sample.
pub(super) fn next_lines(pending: &[Piece], reply: &Reply) -> Vec<Vec<Piece>> {
    let extend = |piece: Piece| {
        let mut line = pending.to_vec();
        line.push(piece);
        line
    };
    let mut lines = reply
        .children
        .iter()
        .map(|word| extend(Piece::keyword(word)))
        .collect::<Vec<_>>();
    let slots = required_slots(&reply.hint);
    let filled = pending
        .iter()
        .rev()
        .take_while(|piece| piece.label.starts_with('{'))
        .count();
    if reply.choices.is_empty() {
        if reply.children.is_empty()
            && let Some(slot) = slots.get(filled)
        {
            lines.push(extend(Piece {
                word: sample(slot).to_owned(),
                label: format!("{{{slot}}}"),
            }));
        }
    } else {
        let literal = hint_words(&reply.hint);
        let slot = slots
            .get(filled)
            .or_else(|| slots.last())
            .copied()
            .unwrap_or("arg");
        let interface =
            matches!(slot, "name" | "interface" | "iface") && reply.hint.contains("interface");
        for (group, value) in representatives(&reply.choices, interface) {
            if literal.contains(&value) && is_command_word(&value) {
                lines.push(extend(Piece::keyword(&value)));
            } else {
                let suffix = if group.is_empty() {
                    String::new()
                } else {
                    format!("~{group}")
                };
                lines.push(extend(Piece {
                    word: value,
                    label: format!("{{{slot}}}{suffix}"),
                }));
            }
        }
    }
    lines.retain(|line| line.len() <= MAX_WORDS);
    lines
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests;
