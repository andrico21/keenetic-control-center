//! The router's command tree as the crawler writes it.
//!
//! The crawler is `kcc-capture --complete`: keyword paths, argument placeholders, syntax
//! hints, `cr` flags and the router's description of each child keyword. The merge into the
//! shards never reads the descriptions; only `catalog descriptions` does.

use alloc::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// A command-tree file: nodes keyed by their line with argument slots as `{name}` placeholders (an
/// interface type may follow as `{name}~Type`), plus optional metadata.
#[derive(Debug, Deserialize)]
pub(super) struct Document {
    /// Optional facts about the crawl.
    #[serde(default)]
    pub meta: Meta,
    /// Nodes keyed by their placeholder line; the empty key is the root.
    pub nodes: BTreeMap<String, Node>,
}

/// Facts about a crawl that the tree file may carry.
#[derive(Debug, Default, Deserialize)]
pub(super) struct Meta {
    /// Hardware model the tree was crawled on.
    #[serde(default)]
    pub model: Option<String>,
}

/// One node: what `help` answered for the line.
#[derive(Debug, Default, Deserialize)]
pub(super) struct Node {
    /// The router's syntax hint of the node.
    #[serde(default)]
    pub hint: String,
    /// The line is executable as it stands.
    #[serde(default)]
    pub cr: bool,
    /// Child keywords with the router's description of each; empty where the tree has none
    /// (an object of keyword to description, or a plain list).
    #[serde(default, deserialize_with = "keywords")]
    pub children: BTreeMap<String, String>,
}

/// Reads child keywords from an object or a list.
///
/// An object maps each keyword to its description, given as text or as the `help` record
/// that holds it.
///
/// # Errors
///
/// The deserializer's error for any other shape.
fn keywords<'de, D>(deserializer: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: Deserializer<'de>,
{
    /// The two accepted shapes.
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Shape {
        /// Keyword to description.
        Described(BTreeMap<String, Value>),
        /// Keywords alone.
        Plain(BTreeSet<String>),
    }
    Ok(match Shape::deserialize(deserializer)? {
        Shape::Described(map) => map
            .into_iter()
            .map(|(word, value)| {
                let text = value
                    .as_str()
                    .or_else(|| value.get("description").and_then(Value::as_str))
                    .unwrap_or_default()
                    .to_owned();
                (word, text)
            })
            .collect(),
        Shape::Plain(set) => set.into_iter().map(|word| (word, String::new())).collect(),
    })
}

/// Every node that shares one keyword path (its argument slots and interface-type variants).
#[derive(Debug, Default)]
pub(super) struct Group {
    /// The distinct non-empty hints of the variants.
    pub hints: BTreeSet<String>,
    /// Any variant is executable.
    pub cr: bool,
    /// Any variant has child keywords.
    pub has_children: bool,
    /// The placeholder keys of the variants.
    pub keys: BTreeSet<String>,
}

/// One token of a node key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Token<'key> {
    /// A command word.
    Word(&'key str),
    /// An argument slot, `{name}` or `{name}~Type`.
    Slot,
}

/// Splits a node key into words and argument slots.
pub(super) fn tokens(key: &str) -> Vec<Token<'_>> {
    key.split(' ')
        .filter(|part| !part.is_empty())
        .map(|part| {
            if part.starts_with('{') {
                Token::Slot
            } else {
                Token::Word(part)
            }
        })
        .collect()
}

/// The keyword path of a node key: its words without argument slots.
pub(super) fn keyword_path(key: &str) -> String {
    tokens(key)
        .into_iter()
        .filter_map(|token| match token {
            Token::Word(word) => Some(word),
            Token::Slot => None,
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Whether every word of `key` is a plain keyword (a hint with literal quotes or braces
/// can make the crawler record junk nodes).
fn clean(key: &str) -> bool {
    tokens(key).into_iter().all(|token| match token {
        Token::Word(word) => word
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-')),
        Token::Slot => true,
    })
}

/// Groups the configuration and `show` nodes by keyword path; the `no` subtree is left out
/// (a `no` form is a property of its command, not a command).
pub(super) fn groups(document: &Document) -> BTreeMap<String, Group> {
    let mut groups = BTreeMap::<String, Group>::new();
    for (key, node) in &document.nodes {
        let path = keyword_path(key);
        if path.is_empty() || path.split(' ').next() == Some("no") || !clean(key) {
            continue;
        }
        let group = groups.entry(path).or_default();
        if !node.hint.is_empty() {
            let _inserted = group.hints.insert(node.hint.clone());
        }
        group.cr |= node.cr;
        group.has_children |= !node.children.is_empty();
        let _inserted = group.keys.insert(key.clone());
    }
    groups
}

/// The description of every child keyword of the configuration and `show` nodes, by keyword
/// path, in node key order; the `no` subtree is left out.
pub(super) fn descriptions(document: &Document) -> impl Iterator<Item = (String, &str)> {
    document
        .nodes
        .iter()
        .filter(|(key, _node)| clean(key))
        .flat_map(|(key, node)| {
            let parent = keyword_path(key);
            node.children.iter().filter_map(move |(word, text)| {
                let path = if parent.is_empty() {
                    word.clone()
                } else {
                    format!("{parent} {word}")
                };
                (path.split(' ').next() != Some("no")).then_some((path, text.as_str()))
            })
        })
}
