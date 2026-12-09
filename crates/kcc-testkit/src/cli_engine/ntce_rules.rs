//! Simulator grammar of the `ntce` commands: `IntelliQoS`, the analyser's switches, the upstream
//! rate limits, the application filter assignments and the application filter profiles.
//!
//! The lines of the `ntce` node are children of one `ntce` context; a profile is a context of
//! its own (`ntce filter profile <name>`) whose children are its kind, description, schedule
//! and rules, so that creating a profile again enters it and keeps what it holds, as a router
//! does. Assumed, from the catalog: the router's own printing of a profile.

use super::{engine::Shape, tokens::starts_with};

/// The words of the context of every `ntce` line that is not a profile's.
const NTCE: usize = 1;

/// The words of the context of a profile: `ntce filter profile <name>`.
const PROFILE: usize = 4;

/// Classifies one `ntce` command (without a leading `no`).
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    if !starts_with(command, &["ntce"]) {
        return None;
    }
    if starts_with(command, &["ntce", "filter", "profile"]) && command.len() >= PROFILE {
        return Some(profile(command));
    }
    if command.len() == NTCE {
        return Some(row(NTCE, 0));
    }
    let leaf = command.get(NTCE..)?;
    let identity = if starts_with(leaf, &["qos", "enable"]) || starts_with(leaf, &["stats"]) {
        2
    } else if starts_with(leaf, &["qos", "category"]) {
        3
    } else if starts_with(leaf, &["memory-watcher"]) || starts_with(leaf, &["debug"]) {
        1
    } else if starts_with(leaf, &["upstream", "rate-limit"])
        || starts_with(leaf, &["filter", "assign"])
    {
        4
    } else {
        return None;
    };
    Some(row(NTCE, identity))
}

/// A profile line: the context `ntce filter profile <name>`, and the member below it.
fn profile(command: &[String]) -> Shape {
    let identity = match command.get(PROFILE).map(String::as_str) {
        Some("application" | "group") => 2,
        Some(_) => 1,
        None => 0,
    };
    row(PROFILE, identity)
}

/// A row under a context of `context_words`, replaced by its first `identity_words`.
const fn row(context_words: usize, identity_words: usize) -> Shape {
    Shape {
        context_words,
        identity_words,
        exact_removal: false,
    }
}
