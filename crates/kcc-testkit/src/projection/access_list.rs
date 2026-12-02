//! `show rc access-list` as KN-1811 on 5.1.10 answers it: one flat list of rows.
//!
//! Each rule is a row of its own fields (all text, `disable` a boolean) with the list's
//! name as `acl` and an opaque 32-hex-digit `index`, and a `{acl, auto-delete}` row closes
//! a list that has `auto-delete`.
//!
//! The simulator derives `index` from the list name and the rule's words, so it stays
//! put while the rule's properties change or the rule moves. A `schedule` member and the
//! source port members are assumed (not in the capture).

use core::fmt::Write as _;

use md5::{Digest as _, Md5};
use serde_json::{Map, Value, json};

use super::matching;

/// The rule properties a line under a rule sets.
const PROPERTIES: [&str; 3] = ["disable", "description", "schedule"];

/// One list's rows in the making.
struct List {
    /// The list's name.
    name: String,
    /// Its rule rows.
    rows: Vec<Map<String, Value>>,
    /// Whether `auto-delete` closes it.
    auto_delete: bool,
}

/// Projects every `access-list <name> ...` line into the router's flat rows.
pub(super) fn project(command_lines: &[Vec<String>]) -> Value {
    let mut lists: Vec<List> = Vec::new();
    let mut indexes: Vec<String> = Vec::new();
    for line in matching(command_lines, &["access-list"]) {
        let Some((name, tail)) = line.split_first() else {
            continue;
        };
        let position = lists
            .iter()
            .position(|list| list.name == *name)
            .unwrap_or_else(|| {
                lists.push(List {
                    name: name.clone(),
                    rows: Vec::new(),
                    auto_delete: false,
                });
                lists.len().saturating_sub(1)
            });
        let Some(list) = lists.get_mut(position) else {
            continue;
        };
        match tail {
            [only] if only == "auto-delete" => list.auto_delete = true,
            [action, keyword, rest @ ..]
                if is_action(action) && PROPERTIES.contains(&keyword.as_str()) =>
            {
                if let Some(row) = list.rows.last_mut() {
                    property(row, keyword, rest);
                }
            }
            [action, _, ..] if is_action(action) => {
                list.rows.push(rule(name, tail, &mut indexes));
            }
            _ => {}
        }
    }
    let mut rows = Vec::new();
    for list in lists {
        rows.extend(list.rows.into_iter().map(Value::Object));
        if list.auto_delete {
            rows.push(json!({"acl": list.name, "auto-delete": true}));
        }
    }
    Value::Array(rows)
}

/// Whether `word` is a rule's decision.
fn is_action(word: &str) -> bool {
    word == "permit" || word == "deny"
}

/// Sets the property `keyword` with the words `rest` on the rule `row`.
fn property(row: &mut Map<String, Value>, keyword: &str, rest: &[String]) {
    let value = match keyword {
        "disable" => Value::Bool(true),
        _ => Value::String(rest.join(" ")),
    };
    drop(row.insert(keyword.to_owned(), value));
}

/// The row of the rule `words` of the list `name`, with an index no other row has.
fn rule(name: &str, words: &[String], indexes: &mut Vec<String>) -> Map<String, Value> {
    let mut row = Map::new();
    let mut put = |key: &str, value: &str| {
        drop(row.insert(key.to_owned(), Value::String(value.to_owned())));
    };
    put("acl", name);
    let mut seed = format!("{name} {}", words.join(" "));
    let index = loop {
        let candidate = hex(&seed);
        if !indexes.contains(&candidate) {
            break candidate;
        }
        seed.push('#');
    };
    indexes.push(index.clone());
    put("index", &index);
    let [action, protocol, rest @ ..] = words else {
        return row;
    };
    put("action", action);
    put("protocol", protocol);
    let after_source = side(&mut put, rest, ("source", "source-mask"), SOURCE_PORT);
    let _rest: &[String] = side(
        &mut put,
        after_source,
        ("destination", "destination-mask"),
        DESTINATION_PORT,
    );
    row
}

/// The member names of one side's port: the operator, the port and the range end.
type PortKeys = (&'static str, &'static str, &'static str);

/// The source port members.
const SOURCE_PORT: PortKeys = ("src-port-operator", "source-port", "source-end-port");

/// The destination port members.
const DESTINATION_PORT: PortKeys = (
    "dst-port-operator",
    "destination-port",
    "destination-end-port",
);

/// Puts the address, mask and port of one rule side; returns the words after it.
fn side<'words, F>(
    put: &mut F,
    words: &'words [String],
    (address_key, mask_key): (&str, &str),
    (operator_key, port_key, end_key): PortKeys,
) -> &'words [String]
where
    F: FnMut(&str, &str),
{
    let [address, mask, rest @ ..] = words else {
        return &[];
    };
    put(address_key, address);
    put(mask_key, mask);
    match rest {
        [keyword, range, start, end, tail @ ..] if keyword == "port" && range == "range" => {
            put(operator_key, range);
            put(port_key, start);
            put(end_key, end);
            tail
        }
        [keyword, operator, value, tail @ ..] if keyword == "port" => {
            put(operator_key, operator);
            put(port_key, value);
            tail
        }
        _ => rest,
    }
}

/// The lowercase hex MD5 digest of `seed`.
pub(super) fn hex(seed: &str) -> String {
    let mut text = String::new();
    for byte in Md5::digest(seed.as_bytes()) {
        let _result = write!(text, "{byte:02x}");
    }
    text
}
