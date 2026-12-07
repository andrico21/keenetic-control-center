//! Simulator grammar of the options of a published web application.
//!
//! The options are `ip http proxy <name> security-level <level>`, `auth`, `domain ndns` and
//! `ssl redirect`. Each replaces the line of its own option under its own name and leaves
//! the entry's other lines alone.

use super::{engine::Shape, tokens::starts_with};

/// Classifies one option line of a proxy entry; `no` removes the option.
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    if !starts_with(command, &["ip", "http", "proxy"]) {
        return None;
    }
    let option = command.get(4).map(String::as_str)?;
    let (identity_words, length) = match option {
        "security-level" | "domain" | "ssl" if command.len() == 6 => (5, 6),
        "auth" if command.len() == 5 => (5, 5),
        _ => return None,
    };
    (command.len() == length).then_some(Shape {
        context_words: 0,
        identity_words,
        exact_removal: false,
    })
}
