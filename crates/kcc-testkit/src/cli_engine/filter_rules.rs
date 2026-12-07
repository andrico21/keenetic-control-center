//! Simulator grammar of the filters assigned to clients: `dns-proxy filter assign host
//! preset|profile <mac> <name>` replaces the client's row of that kind, and `no ... <mac>`
//! removes it.

use super::{engine::Shape, tokens::starts_with};

/// Classifies one assignment line of a client.
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    if !starts_with(command, &["dns-proxy", "filter", "assign", "host"]) {
        return None;
    }
    let kind = command.get(4).map(String::as_str)?;
    (matches!(kind, "preset" | "profile") && matches!(command.len(), 6 | 7)).then_some(Shape {
        context_words: 0,
        identity_words: 6,
        exact_removal: false,
    })
}
