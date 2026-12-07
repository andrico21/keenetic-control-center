//! The configured link lines around a port change.

use super::Setting;
use crate::system::setting::{Lines, starting};

/// The link lines of every port other than `name`: the neighbours a change must not touch.
pub(super) fn others(lines: &Lines, name: &str) -> Vec<Vec<String>> {
    lines
        .iter()
        .filter(|line| line.first().is_some_and(|word| word == "interface"))
        .filter(|line| line.get(1).is_some_and(|port| port != name))
        .filter(|line| {
            matches!(
                (
                    line.get(2).map(String::as_str),
                    line.get(3).map(String::as_str)
                ),
                (Some("speed" | "duplex" | "flowcontrol"), _)
                    | (Some("switchport"), Some("link-group"))
            )
        })
        .cloned()
        .collect()
}

/// The configured lines of the port `port` that extend the line `setting` writes: the same
/// setting with more words after it (`flowcontrol on send`, `switchport link-group 3`).
pub(super) fn longer(lines: &Lines, port: &str, setting: Setting) -> Vec<Vec<String>> {
    let mut prefix = vec!["interface", port];
    prefix.extend(setting.kind().tail());
    let mut written = vec!["interface", port];
    written.extend(setting.tail());
    starting(lines, &prefix)
        .filter(|line| line.len() > written.len())
        .cloned()
        .collect()
}
