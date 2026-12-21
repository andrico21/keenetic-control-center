use serde_json::Value;

use super::{Shared, lock};
use crate::tree;

/// Returns a fault or migration response when `line` is intercepted.
pub(super) fn intercept(shared: &Shared, line: &str) -> Option<Value> {
    if shared.silent_noop(line) {
        return Some(tree::status("message", "saved."));
    }
    if shared.reject_parse(line) {
        let message = shared
            .faults
            .parse_failure_message
            .as_deref()
            .unwrap_or("injected parser failure.");
        return Some(tree::status("error", message));
    }
    let intercepted = lock(&shared.migration).intercept(line);
    if let Some(response) = intercepted {
        return Some(response);
    }
    let words = line.split_whitespace().collect::<Vec<_>>();
    if let ["components", "list-sandboxes"] = words.as_slice() {
        return Some(list_sandboxes(shared));
    }
    if let ["interface", _bridge, "include" | "inherit", member] = words.as_slice()
        && !shared.interface_exists(member)
    {
        return Some(tree::status("error", "interface not found."));
    }
    if let [
        "media",
        name,
        "initialize",
        preset @ ("default" | "ext4" | "ntfs"),
    ] = words.as_slice()
        && shared.media_listed(name)
    {
        lock(&shared.media_init).start(name, preset);
        return Some(tree::status("message", "initialization started."));
    }
    if !shared.silent_noop("parse")
        && let Some(answer) = lock(&shared.files).apply(&words)
    {
        return Some(answer);
    }
    if !shared.silent_noop("parse")
        && let Some(answer) = super::backup::command(shared, &words)
    {
        return Some(answer);
    }
    if let ["opkg", "disk", _disk, url] = words.as_slice() {
        lock(&shared.entware_install).start(url);
    }
    shared
        .wipe_routes(line)
        .or_else(|| shared.wipe_forwards(line))
}

/// Answers `components list-sandboxes`: the rows a mesh member's `fw-update-sandboxes` uses, or
/// the answer a test planted (an assumed answer).
fn list_sandboxes(shared: &Shared) -> Value {
    shared
        .show
        .get("components/list-sandboxes")
        .cloned()
        .unwrap_or_else(|| {
            serde_json::json!([
                {"name": "stable", "version": "5.1.10"},
                {"name": "preview", "version": "5.1.11"},
            ])
        })
}
