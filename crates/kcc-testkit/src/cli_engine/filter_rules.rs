//! Simulator grammar of the DNS filter lines.
//!
//! `dns-proxy filter assign host preset|profile <mac> <name>` replaces the client's row of that
//! kind, and `no ... <mac>` removes it. `dns-proxy filter profile <name> [description <text>]`
//! creates a custom profile, and `no ... <name>` removes it with its description.

use kcc_config::config_text::Ast;

use super::{
    engine::Shape,
    tokens::{starts_with, words},
};

/// Removes the custom profile of `no dns-proxy filter profile <name>` with every line of it;
/// `true` once the line is handled.
pub(super) fn apply_profile_removal(ast: &mut Ast, command: &[String], negated: bool) -> bool {
    let removing =
        negated && command.len() == 4 && starts_with(command, &["dns-proxy", "filter", "profile"]);
    if removing {
        ast.nodes
            .retain(|node| words(&node.tokens).get(..4) != Some(command));
    }
    removing
}

/// Classifies one assignment line of a client.
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    if starts_with(command, &["dns-proxy", "filter", "profile"]) {
        let bare = command.len() == 4;
        let described = command.get(4).is_some_and(|word| word == "description");
        return (bare || described && command.len() == 6).then_some(Shape {
            context_words: 0,
            identity_words: if bare { 4 } else { 5 },
            exact_removal: bare,
        });
    }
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
