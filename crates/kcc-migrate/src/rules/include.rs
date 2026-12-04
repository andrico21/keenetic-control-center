//! The key under which an operator includes a hardware-bound line.

use kcc_config::{config_text::CliLine, secrets::expanded_words};

/// The key of `line` in [`Choices::include`](crate::planner::Choices::include).
///
/// It is the line's words without its last one, the way a scalar overwrite is keyed: the
/// value, which may be a secret, never enters a key, and a key stays the same when other
/// lines of the source are left out. A collection entry (`interface <name> include
/// <member>`) is keyed by the whole line instead: its last word names the entry, not a
/// value, and its siblings must not share its key.
#[inline]
#[must_use]
pub fn key(line: &CliLine) -> Option<String> {
    let words = expanded_words(&line.tokens);
    match words.as_slice() {
        ["interface", _, "include" | "inherit", _] => Some(words.join(" ")),
        [..] => words.split_last().map(|(_, rest)| rest.join(" ")),
    }
}
