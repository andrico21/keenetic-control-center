//! Simulator grammar of the keyword filter, the `ip hotspot filter` commands: the profiles and
//! their assignments to clients and segments.
//!
//! A profile is a context of its own (`ip hotspot filter profile <name>`) whose children are its
//! description, keyword group, schedule and switch, so that creating a profile again enters it
//! and keeps what it holds, as a router does. An assignment is one line replaced by its row
//! (`ip hotspot filter assign host <mac>` or `... interface <interface>`). Assumed, from the
//! catalog: the router's own printing of both.

use super::{engine::Shape, tokens::starts_with};

/// The words of the context of a profile: `ip hotspot filter profile <name>`.
const PROFILE: usize = 5;

/// The words that name an assignment's row: `ip hotspot filter assign host <mac>`.
const ROW: usize = 6;

/// Classifies one keyword filter command (without a leading `no`).
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    if starts_with(command, &["ip", "hotspot", "filter", "profile"]) && command.len() >= PROFILE {
        let identity = usize::from(command.len() > PROFILE);
        return Some(row(PROFILE, identity));
    }
    if starts_with(command, &["ip", "hotspot", "filter", "assign"])
        && matches!(
            command.get(4).map(String::as_str),
            Some("host" | "interface")
        )
        && command.len() >= ROW
    {
        return Some(row(0, ROW));
    }
    None
}

/// A row under a context of `context_words`, replaced by its first `identity_words`.
const fn row(context_words: usize, identity_words: usize) -> Shape {
    Shape {
        context_words,
        identity_words,
        exact_removal: false,
    }
}
