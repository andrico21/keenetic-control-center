//! The members the router fills for the rows of a table page, and whether the page shows them.
//!
//! A member is shown when the visible text of a cell of one of the page's tables holds one of
//! its values as a whole token, under a named column.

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

/// The verdict on the members of one page: which column of the page's tables shows each, which
/// it shows nowhere and which had nothing to compare.
#[derive(Debug, Default)]
pub(crate) struct Verdict {
    /// Each member some cell shows, with the headers of the columns that show it.
    pub shown: BTreeMap<String, BTreeSet<String>>,
    /// The members with a checkable value that no cell of the page shows.
    pub not_shown: Vec<String>,
    /// The members with no value of [`SHORTEST`] or more characters: nothing tells them from
    /// noise, so they are unchecked, not shown.
    pub unchecked: Vec<String>,
}

/// One table of a page: its column headers and the visible text of every body cell.
struct Table {
    /// The header of each column, in order.
    heads: Vec<String>,
    /// The cell texts of each body row, in column order.
    rows: Vec<Vec<String>>,
}

/// `text` as askama escaped it in a page, back to what the browser shows.
fn unescaped(text: &str) -> String {
    text.replace("&#60;", "<")
        .replace("&#62;", ">")
        .replace("&#34;", "\"")
        .replace("&#39;", "'")
        .replace("&#38;", "&")
}

/// The text of `html` without its tags, unescaped, whitespace collapsed to single spaces.
fn visible(html: &str) -> String {
    let mut text = String::new();
    let mut in_tag = false;
    for character in html.chars() {
        match character {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => text.push(character),
            _ => {}
        }
    }
    unescaped(&text)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The byte offset of the next `<td` or `<th` opening tag in `text`.
fn next_cell(text: &str) -> Option<usize> {
    text.match_indices("<t").map(|(at, _)| at).find(|at| {
        let tail = text.get(*at..).unwrap_or_default();
        (tail.starts_with("<td") || tail.starts_with("<th"))
            && tail
                .chars()
                .nth(3)
                .is_some_and(|next| next == '>' || next == ' ')
    })
}

/// The visible texts of the cells (`<th` or `<td`) of `fragment`, in order.
fn cells(fragment: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut rest = fragment;
    while let Some(at) = next_cell(rest) {
        let Some((_, after)) = rest.get(at..).and_then(|tail| tail.split_once('>')) else {
            break;
        };
        let end = ["</td>", "</th>"]
            .iter()
            .filter_map(|close| after.find(close))
            .min()
            .unwrap_or(after.len());
        found.push(visible(after.get(..end).unwrap_or_default()));
        rest = after.get(end..).unwrap_or_default();
    }
    found
}

/// The tables of `html`.
fn tables(html: &str) -> Vec<Table> {
    html.split("<table")
        .skip(1)
        .filter_map(|rest| rest.split_once("</table>"))
        .map(|(table, _)| {
            let section = |open: &str, close: &str| {
                table
                    .split_once(open)
                    .and_then(|(_, tail)| tail.split_once(close))
                    .map_or_default(|(inside, _)| inside.to_owned())
            };
            Table {
                heads: cells(&section("<thead>", "</thead>")),
                rows: section("<tbody>", "</tbody>")
                    .split("<tr>")
                    .skip(1)
                    .map(cells)
                    .collect(),
            }
        })
        .collect()
}

/// Whether `value` occurs in `text` as a whole token: the characters around it are no part of a
/// word or an address (`192.0.2.1` is not in `192.0.2.10`; `192.0.2.1:80` and `192.0.2.1/24`
/// hold `192.0.2.1`).
fn has_token(text: &str, value: &str) -> bool {
    let part = |letter: char| letter.is_alphanumeric() || ".-_".contains(letter);
    text.match_indices(value).any(|(at, _)| {
        let before = text.get(..at).and_then(|head| head.chars().next_back());
        let after = text
            .get(at.saturating_add(value.len())..)
            .and_then(|tail| tail.chars().next());
        !before.is_some_and(part) && !after.is_some_and(part)
    })
}

/// The members of `found` against the cells of the tables of the page `html`.
///
/// A member is shown when one of its value texts is a cell's visible text, as a whole token,
/// in a column whose header is then named; attributes, forms and headings of the page do not
/// count.
pub(crate) fn check(found: &BTreeMap<String, BTreeSet<String>>, html: &str) -> Verdict {
    let page = tables(html);
    let mut verdict = Verdict::default();
    for (name, texts) in found {
        if texts.is_empty() {
            verdict.unchecked.push(name.clone());
            continue;
        }
        let values: Vec<String> = texts
            .iter()
            .map(|text| text.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        let mut heads = BTreeSet::new();
        for table in &page {
            for row in &table.rows {
                for (index, cell) in row.iter().enumerate() {
                    if values.iter().any(|value| has_token(cell, value)) {
                        let _first: bool =
                            heads.insert(table.heads.get(index).cloned().unwrap_or_default());
                    }
                }
            }
        }
        if heads.is_empty() {
            verdict.not_shown.push(name.clone());
        } else {
            drop(verdict.shown.insert(name.clone(), heads));
        }
    }
    verdict
}
