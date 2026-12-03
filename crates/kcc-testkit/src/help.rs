//! The fake router's `help` command completion.
//!
//! A real router answers `POST /rci/ [{"help": ["<line>", ...]}]` with one
//! `{"help": {completion, hint, command, choice, cr}}` per line: the child keywords with a
//! description, the syntax hint, the values of the next argument slot, and `cr` when the
//! line is executable. This module answers the same shape from a synthetic command tree
//! (`fixtures/help-tree.json`), so a client of `help` and the `kcc-capture --complete`
//! crawler can be tested without a router. The tree holds only invented keywords, hints and
//! object names.

use alloc::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use serde_json::{Map, Value, json};

/// The synthetic command tree the fake completes from.
pub const TREE: &str = include_str!("../fixtures/help-tree.json");

/// The description every keyword carries in the fake's answers.
pub const DESCRIPTION: &str = "synthetic help text";

/// One answered line of the tree.
#[derive(Debug, Default)]
struct Entry {
    /// The syntax hint.
    hint: String,
    /// The line is executable.
    cr: bool,
    /// The child keywords.
    children: BTreeSet<String>,
    /// The values of the next argument slot.
    choices: Vec<String>,
}

/// The parsed tree: entries by node key (argument slots as `{name}` or `{name}~Type`).
#[derive(Debug, Default)]
struct Tree {
    /// Entries by key; the empty key is the root.
    entries: BTreeMap<String, Entry>,
}

/// The parsed fixture. A malformed fixture would give an empty tree; a test pins it.
static PARSED: LazyLock<Tree> = LazyLock::new(|| Tree::parse(TREE).unwrap_or_default());

/// The letters that start each path component of an object name: `WifiMaster0/AccessPoint1`
/// is `WifiMaster/AccessPoint`.
fn type_group(name: &str) -> String {
    name.split('/')
        .map(|part| {
            part.chars()
                .take_while(char::is_ascii_alphabetic)
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("/")
}

impl Tree {
    /// Reads the fixture's `nodes` and `choices`.
    fn parse(text: &str) -> Option<Self> {
        let document = serde_json::from_str::<Value>(text).ok()?;
        let words = |value: &Value| {
            value.as_array().map_or_default(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect::<Vec<_>>()
            })
        };
        let mut entries = BTreeMap::new();
        for (key, node) in document.get("nodes")?.as_object()? {
            let children = node.get("children").map_or_default(words);
            drop(
                entries.insert(
                    key.clone(),
                    Entry {
                        hint: node
                            .get("hint")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        cr: node.get("cr").and_then(Value::as_bool).unwrap_or(false),
                        children: children.into_iter().collect(),
                        choices: Vec::new(),
                    },
                ),
            );
        }
        for (key, values) in document.get("choices")?.as_object()? {
            if let Some(entry) = entries.get_mut(key) {
                entry.choices = words(values);
            }
        }
        Some(Self { entries })
    }

    /// The node reached from `key` by one more word: a child keyword, else an argument slot
    /// whose type (if it has one) is the word's.
    fn step(&self, key: &str, word: &str) -> Option<String> {
        let prefix = if key.is_empty() {
            String::new()
        } else {
            format!("{key} ")
        };
        let entry = self.entries.get(key)?;
        if entry.children.contains(word) {
            return Some(format!("{prefix}{word}"));
        }
        self.entries.keys().find_map(|candidate| {
            let slot = candidate.strip_prefix(&prefix)?;
            let (name, kind) = slot.split_once('~').unwrap_or((slot, ""));
            (name.starts_with('{')
                && name.ends_with('}')
                && !name.contains(' ')
                && !kind.contains(' ')
                && (kind.is_empty() || kind == type_group(word)))
            .then(|| candidate.clone())
        })
    }

    /// The node a line of whole words ends at.
    fn reach(&self, words: &[&str]) -> Option<String> {
        words
            .iter()
            .try_fold(String::new(), |key, word| self.step(&key, word))
    }

    /// The answer for one line.
    fn complete(&self, line: &str) -> Value {
        let words = line.split_whitespace().collect::<Vec<_>>();
        let whole = line.is_empty() || line.ends_with(' ');
        let (start, partial) = if whole {
            (words.as_slice(), "")
        } else {
            words
                .split_last()
                .map_or((words.as_slice(), ""), |(last, rest)| (rest, *last))
        };
        let Some(entry) = self.reach(start).and_then(|key| self.entries.get(&key)) else {
            return json!({"help": {"completion": "", "hint": ""}});
        };
        let mut reply = Map::new();
        let matching = entry
            .children
            .iter()
            .filter(|word| word.starts_with(partial))
            .collect::<Vec<_>>();
        let completion = match matching.as_slice() {
            [only] if !partial.is_empty() => {
                format!("{} ", only.get(partial.len()..).unwrap_or_default())
            }
            _ => String::new(),
        };
        drop(reply.insert("completion".to_owned(), json!(completion)));
        drop(reply.insert(
            "hint".to_owned(),
            json!(if partial.is_empty() {
                entry.hint.as_str()
            } else {
                ""
            }),
        ));
        if !matching.is_empty() {
            let commands = matching
                .iter()
                .map(|word| ((*word).clone(), json!({"description": DESCRIPTION})))
                .collect::<Map<_, _>>();
            drop(reply.insert("command".to_owned(), Value::Object(commands)));
        }
        if partial.is_empty() {
            if !entry.choices.is_empty() {
                drop(reply.insert("choice".to_owned(), json!(entry.choices)));
            }
            if entry.cr {
                drop(reply.insert("cr".to_owned(), json!({})));
            }
        }
        json!({"help": reply})
    }
}

/// Answers one `help` item: `lines` is the item's value, one line or a list of lines. The
/// answer holds one `{"help": ...}` per line, in order; a line that is not text answers like
/// an unknown one.
pub(crate) fn answer(lines: &Value) -> Value {
    let asked = match lines {
        Value::Array(items) => items.iter().collect::<Vec<_>>(),
        text @ (Value::Null
        | Value::Bool(_)
        | Value::Number(_)
        | Value::String(_)
        | Value::Object(_)) => vec![text],
    };
    let answers = asked
        .into_iter()
        .map(|line| PARSED.complete(line.as_str().unwrap_or("x\u{1}")))
        .collect::<Vec<_>>();
    json!({"help": answers})
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use serde_json::{Value, json};

    use super::{DESCRIPTION, PARSED, TREE, answer};

    /// Todo 43: the committed fixture parses and has a root.
    #[test]
    fn the_fixture_parses() {
        assert!(PARSED.entries.contains_key(""), "the root node");
        assert!(serde_json::from_str::<Value>(TREE).is_ok(), "valid JSON");
    }

    /// Todo 43: the fake answers `help` in the router's shape.
    ///
    /// One answer per line, a description for every keyword, the completion of a partial
    /// word, `cr` for an executable line, and an empty answer for an unknown one.
    #[test]
    fn the_fake_answers_help_in_the_real_shape() {
        let lines = json!(["", "show ", "show v", "show version ", "nosuch "]);
        let answers = answer(&lines);
        let at = |path: &str| answers.pointer(path).cloned();
        assert_eq!(
            at("/help/0/help/command/show/description"),
            Some(json!(DESCRIPTION))
        );
        assert_eq!(
            at("/help/1/help/command/version/description"),
            Some(json!(DESCRIPTION))
        );
        assert_eq!(at("/help/2/help/completion"), Some(json!("ersion ")));
        assert_eq!(at("/help/3/help/cr"), Some(json!({})));
        assert_eq!(at("/help/4/help/hint"), Some(json!("")));
        assert_eq!(at("/help/4/help/command"), None);
    }

    /// Todo 43: an interface name selects the node of its type, and the type's own commands
    /// follow.
    #[test]
    fn an_interface_name_selects_the_variant_of_its_type() {
        let answers = answer(&json!([
            "interface Bridge0 ",
            "interface WifiMaster0/AccessPoint0 "
        ]));
        assert_eq!(
            answers.pointer("/help/0/help/command/description/description"),
            Some(&json!(DESCRIPTION))
        );
        assert_eq!(
            answers.pointer("/help/1/help/command/authentication/description"),
            Some(&json!(DESCRIPTION))
        );
        assert_eq!(answers.pointer("/help/1/help/command/description"), None);
    }
}
