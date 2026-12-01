//! The members the router fills for the rows of a table page, and whether the page shows
//! them: a member is shown when the page holds the text of one of its values.

use alloc::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

/// The shortest value text that tells a column from noise (`1`, `up`, `true`).
const SHORTEST: usize = 4;

/// The rows at `value`: an array's elements, an object's values.
pub(crate) fn rows(value: &Value) -> Vec<&Value> {
    match value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(members) => members.values().collect(),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Vec::new(),
    }
}

/// Every text of the scalar leaves below `value`.
fn leaves(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::String(text) if text.chars().count() >= SHORTEST => {
            let _first: bool = out.insert(text.clone());
        }
        Value::Number(number) if number.to_string().len() >= SHORTEST => {
            let _first: bool = out.insert(number.to_string());
        }
        Value::Array(items) => items.iter().for_each(|item| leaves(item, out)),
        Value::Object(members) => members.values().for_each(|member| leaves(member, out)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// The top-level members of the row objects, each with the texts of its values.
pub(crate) fn members(rows: &[&Value]) -> BTreeMap<String, BTreeSet<String>> {
    let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for row in rows {
        for (name, value) in row.as_object().into_iter().flatten() {
            leaves(value, found.entry(name.clone()).or_default());
        }
    }
    found
}

/// The members of `found` whose value texts the page `html` shows none of; a member with no
/// value text (flags and short numbers) is left out: nothing can tell it from noise.
pub(crate) fn not_shown(found: &BTreeMap<String, BTreeSet<String>>, html: &str) -> Vec<String> {
    found
        .iter()
        .filter(|(_, texts)| !texts.is_empty())
        .filter(|(_, texts)| !texts.iter().any(|text| html.contains(&escaped(text))))
        .map(|(name, _)| name.clone())
        .collect()
}

/// `text` as askama escapes it in a page.
fn escaped(text: &str) -> String {
    text.replace('&', "&#38;")
        .replace('<', "&#60;")
        .replace('>', "&#62;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}
