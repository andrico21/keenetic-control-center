//! Where the items of a page come from: the terms of a source expression.
//!
//! A source is `?` (none yet) or terms joined by `+`; each term is
//! - `rc:<pointer>` or `item:<name>:<pointer>`, the rows at the pointer of the `show rc` tree
//!   or of a captured item, with `#has=<member>` keeping the rows that carry the member;
//! - `type:<name>:<kind>,<kind>`, the entries of the captured item whose `type` is one of
//!   the kinds (compared lowercase);
//! - `config:<prefix>`, the lines of the running configuration, at any depth, that start
//!   with the prefix;
//! - `shown:<n>`, `n` rows the page shows that are no item of the router (a fixed row of a
//!   settings table).

use kcc_testkit::capture::replay::Replay;
use serde_json::Value;

use crate::columns;

/// The items a source names: how many, and the router's rows of them (none for a count of
/// configuration lines).
pub(crate) struct Items {
    /// The number of items.
    pub count: usize,
    /// The router's rows of those items.
    pub rows: Vec<Value>,
}

/// The rows at `pointer` of `node`, kept by `#has=<member>` when the pointer says so.
fn at(node: Option<&Value>, pointer: &str) -> Vec<Value> {
    let (path, has) = pointer
        .split_once("#has=")
        .map_or((pointer, None), |(path, member)| (path, Some(member)));
    node.and_then(|value| value.pointer(path))
        .map_or_default(columns::rows)
        .into_iter()
        .filter(|row| has.is_none_or(|member| row.get(member).is_some()))
        .cloned()
        .collect()
}

/// The items of one term of `replay`, whose `show rc` tree is `rc`.
fn term(replay: &Replay, rc: &Value, term: &str) -> Items {
    let (kind, rest) = term.split_once(':').unwrap_or_default();
    let rows: Vec<Value> = match kind {
        "rc" => at(Some(rc), rest),
        "item" => {
            let (name, pointer) = rest.split_once(':').unwrap_or_default();
            at(replay.json(name), pointer)
        }
        "type" => {
            let (name, kinds) = rest.split_once(':').unwrap_or_default();
            let wanted: Vec<&str> = kinds.split(',').collect();
            at(replay.json(name), "")
                .into_iter()
                .filter(|row| {
                    row.get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|found| wanted.contains(&found.to_ascii_lowercase().as_str()))
                })
                .collect()
        }
        "shown" => {
            return Items {
                count: rest.parse().unwrap_or_default(),
                rows: Vec::new(),
            };
        }
        "config" => {
            let lines = replay.running_config().map_or(0, |text| {
                text.lines()
                    .filter(|line| line.trim_start().starts_with(rest))
                    .count()
            });
            return Items {
                count: lines,
                rows: Vec::new(),
            };
        }
        _ => Vec::new(),
    };
    Items {
        count: rows.len(),
        rows,
    }
}

/// The items of `expression`, or `None` for a page with no source yet.
pub(crate) fn items(replay: &Replay, rc: &Value, expression: &str) -> Option<Items> {
    if expression == "?" {
        return None;
    }
    let mut all = Items {
        count: 0,
        rows: Vec::new(),
    };
    for part in expression.split('+') {
        let found = term(replay, rc, part);
        all.count = all.count.saturating_add(found.count);
        all.rows.extend(found.rows);
    }
    Some(all)
}
