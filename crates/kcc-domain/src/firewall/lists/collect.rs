//! The rules of access lists gathered from their configuration lines.
//!
//! A line under a list is, in this order: `rule <index> ...` (a property in the earlier
//! form, matched to its rule by position), `auto-delete` (a property of the list), a
//! property line `permit|deny disable | description <text> | schedule <name>` (a property
//! of the rule above it), or a rule `permit|deny <protocol> ...` (an IPv4 protocol kcc
//! knows; an IPv6 list takes any protocol word, as kcc only shows it). A property line
//! with no rule above it sets nothing. Any other line is no rule and makes its list not
//! placeable: kcc cannot tell whether the router counts it, so no position on that list
//! is trusted.

use super::{
    super::{model::Protocol, rule_words::StoredRule},
    AccessList, ListEntry,
};

/// The words of configuration lines.
type Lines = Vec<Vec<String>>;

/// The properties a rule's own lines set.
const PROPERTIES: [&str; 3] = ["disable", "description", "schedule"];

/// A rule being collected, with what the property lines under it set.
#[derive(Debug)]
struct Pending {
    /// The rule's words.
    words: Vec<String>,
    /// Whether a `disable` line follows it.
    disabled: bool,
    /// The text of a `description` line under it.
    description: Option<String>,
    /// The name of a `schedule` line under it.
    schedule: Option<String>,
}

impl Pending {
    /// Records the property line `keyword` with the words `rest` after it.
    fn set(&mut self, keyword: &str, rest: &[String]) {
        match keyword {
            "disable" => self.disabled = true,
            "description" => self.description = Some(rest.join(" ")),
            _ => self.schedule = rest.first().cloned(),
        }
    }
}

/// One list being collected.
#[derive(Debug)]
struct List {
    /// The list's name.
    name: String,
    /// Its rules in order.
    rules: Vec<Pending>,
    /// Its `rule <index> ...` lines.
    numbered: Lines,
    /// Whether an `auto-delete` line closes it.
    auto_delete: bool,
    /// Whether every line under it is one kcc places.
    placeable: bool,
}

/// Lists being collected from configuration lines.
#[derive(Debug, Default)]
pub(super) struct Collector {
    /// The lists in order of first appearance.
    lists: Vec<List>,
    /// Whether the lists are IPv6 lists, whose rules take any protocol word.
    ipv6: bool,
}

impl Collector {
    /// A collector of IPv6 lists.
    pub(super) const fn ipv6() -> Self {
        Self {
            lists: Vec::new(),
            ipv6: true,
        }
    }

    /// Whether `protocol` is the protocol word of a rule.
    fn protocol(&self, protocol: &str) -> bool {
        !PROPERTIES.contains(&protocol) && (self.ipv6 || Protocol::named(protocol).is_some())
    }

    /// Adds the line `tail` of the list `name`: its context alone, a rule or a property.
    pub(super) fn add(&mut self, name: &str, tail: &[String]) {
        let position = self
            .lists
            .iter()
            .position(|known| known.name == name)
            .unwrap_or_else(|| {
                self.lists.push(List {
                    name: name.to_owned(),
                    rules: Vec::new(),
                    numbered: Vec::new(),
                    auto_delete: false,
                    placeable: true,
                });
                self.lists.len().saturating_sub(1)
            });
        let a_rule = matches!(tail, [action, protocol, ..]
            if matches!(action.as_str(), "permit" | "deny") && self.protocol(protocol));
        let Some(list) = self.lists.get_mut(position) else {
            return;
        };
        match tail {
            [] => {}
            [first, ..] if first == "rule" => list.numbered.push(tail.to_vec()),
            [only] if only == "auto-delete" => list.auto_delete = true,
            [action, keyword, rest @ ..]
                if matches!(action.as_str(), "permit" | "deny")
                    && PROPERTIES.contains(&keyword.as_str()) =>
            {
                if let Some(rule) = list.rules.last_mut() {
                    rule.set(keyword, rest);
                }
            }
            _ if a_rule => list.rules.push(Pending {
                words: tail.to_vec(),
                disabled: false,
                description: None,
                schedule: None,
            }),
            _ => list.placeable = false,
        }
    }

    /// The collected lists.
    pub(super) fn finish(self) -> Vec<AccessList> {
        self.lists
            .into_iter()
            .map(|list| AccessList {
                name: list.name,
                entries: list
                    .rules
                    .into_iter()
                    .enumerate()
                    .map(|(index, rule)| entry(index, rule, &list.numbered))
                    .collect(),
                auto_delete: list.auto_delete,
                placeable: list.placeable,
            })
            .collect()
    }
}

/// The rule `rule` at `index` with its own property lines and its `numbered` ones.
fn entry(index: usize, rule: Pending, numbered: &[Vec<String>]) -> ListEntry {
    let number = index.to_string();
    let value = |keyword: &str| {
        numbered.iter().find_map(|line| match line.as_slice() {
            [word, at, found, value] if word == "rule" && *at == number && found == keyword => {
                Some(value.clone())
            }
            _ => None,
        })
    };
    let disabled = numbered.iter().any(|line| {
        matches!(line.as_slice(), [word, at, found] if word == "rule" && *at == number && found == "disable")
    });
    ListEntry {
        index,
        disabled: rule.disabled || disabled,
        description: rule.description.or_else(|| value("description")),
        schedule: rule.schedule.or_else(|| value("schedule")),
        rule: StoredRule::new(rule.words),
    }
}
