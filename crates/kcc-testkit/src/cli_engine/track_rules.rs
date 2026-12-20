//! Simulated tracking objects and VRRP group lines.
//!
//! `track ip-routing <id> interface <name>` and `track list-boolean <id> <composition>` are
//! keyed by their kind and id, which a second addition replaces and a removal names. A VRRP
//! group's lines sit in the interface's context: `vrrp group <g>` and the group's own
//! settings are keyed by the setting, a tracked object by `track <id>`, and removing the
//! group's line removes the whole group. Whether a real router keeps a group's lines like
//! this is assumed.

use kcc_config::config_text::{Ast, Token};

use super::{
    engine::Shape,
    tokens::{node_from_tokens, starts_with},
};

/// Classifies a tracking object line.
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    let sized = match command {
        [track, kind, ..] if track == "track" && kind == "ip-routing" => {
            matches!(command.len(), 3 | 5)
        }
        [track, kind, ..] if track == "track" && kind == "list-boolean" => {
            matches!(command.len(), 3 | 4)
        }
        _ => false,
    };
    sized.then_some(Shape {
        context_words: 0,
        identity_words: 3,
        exact_removal: false,
    })
}

/// Applies a VRRP group line of an interface; `false` leaves any other line to the leaf table.
pub(super) fn apply_group(ast: &mut Ast, command: &[String], negated: bool) -> bool {
    let [interface, name, leaf @ ..] = command else {
        return false;
    };
    if interface != "interface" || !starts_with(leaf, &["vrrp", "group"]) || leaf.len() < 3 {
        return false;
    }
    let identity = match leaf.get(3..) {
        Some([]) | None => 3,
        Some([keyword, ..]) if keyword == "track" => 5,
        Some(_) => 4,
    };
    let context = ["interface", name.as_str()].map(|word| Token::Word(word.to_owned()));
    let Some(index) = ast
        .nodes
        .iter()
        .position(|node| node.tokens == context)
        .or_else(|| {
            let node = node_from_tokens(&context)?;
            ast.nodes.push(node);
            ast.nodes.len().checked_sub(1)
        })
    else {
        return false;
    };
    let tokens: Vec<Token> = leaf.iter().cloned().map(Token::Word).collect();
    let Some(key) = tokens.get(..identity.min(tokens.len())) else {
        return false;
    };
    let Some(node) = ast.nodes.get_mut(index) else {
        return false;
    };
    let position = node
        .children
        .iter()
        .position(|child| child.tokens.starts_with(key));
    node.children.retain(|child| !child.tokens.starts_with(key));
    if !negated && let Some(child) = node_from_tokens(&tokens) {
        node.children
            .insert(position.unwrap_or(node.children.len()), child);
    }
    true
}
