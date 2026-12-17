//! `show rc access`: the permission rows of the file manager.
//!
//! Assumed (the owner's router has no such row and the capture skipped the read): a list of
//! rows `{"directory", "user", "mode"}` taken from the words of `access <directory> <user>
//! <mode>`; the node is absent while no row is configured.

use serde_json::{Value, json};

use super::matching;

/// The permission rows, none when no row is configured.
pub(super) fn project(command_lines: &[Vec<String>]) -> Option<Value> {
    let rows = matching(command_lines, &["access"])
        .filter_map(|words| match words {
            [directory, user, mode] => {
                Some(json!({"directory": directory, "user": user, "mode": mode}))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    (!rows.is_empty()).then_some(Value::Array(rows))
}
