//! Simulator grammar of the mesh settings and the automatic-update policy.

use kcc_config::config_text::{Ast, Token};

use super::{
    engine::Shape,
    tokens::{node_from_tokens, starts_with, words},
};

/// Applies the removal of a mesh member, and forgets an earlier removal when the member is
/// acquired again; `true` once the line is handled.
///
/// The member's own lines go, and a `mws removed-member <id>` line, which only this simulator
/// writes, keeps the projection from listing a fixture row of that id.
pub(super) fn apply_membership(ast: &mut Ast, command: &[String], negated: bool) -> bool {
    match (negated, command) {
        (true, [mws, member, id]) if mws == "mws" && member == "member" => {
            ast.nodes.retain(|node| {
                let held = words(&node.tokens);
                !((starts_with(&held, &["mws", "member"])
                    || starts_with(&held, &["mws", "acquire"]))
                    && held.get(2) == Some(id))
            });
            let marker = ["mws", "removed-member", id.as_str()]
                .into_iter()
                .map(|word| Token::Word(word.to_owned()))
                .collect::<Vec<_>>();
            if let Some(node) = node_from_tokens(&marker) {
                ast.nodes.push(node);
            }
            true
        }
        (false, [mws, acquire, id, ..]) if mws == "mws" && acquire == "acquire" => {
            ast.nodes.retain(|node| {
                let held = words(&node.tokens);
                !(starts_with(&held, &["mws", "removed-member"]) && held.get(2) == Some(id))
            });
            false
        }
        (false | true, _) => false,
    }
}

/// Classifies the mesh setting and automatic-update lines.
///
/// That is `mws backhaul shutdown`, `mws auto-ap-shutdown`, `mws member <id> update
/// channel <name>` and `components auto-update ...`: a later line of a setting replaces the
/// earlier one, and `no <setting>` removes it.
pub(super) fn shape(command: &[String]) -> Option<Shape> {
    let (identity_words, most) = if starts_with(command, &["mws", "backhaul", "shutdown"]) {
        (3, 3)
    } else if starts_with(command, &["mws", "auto-ap-shutdown"]) {
        (2, 2)
    } else if starts_with(command, &["mws", "member"])
        && command.get(3).is_some_and(|word| word == "update")
        && command.get(4).is_some_and(|word| word == "channel")
    {
        (5, 6)
    } else if starts_with(command, &["components", "auto-update", "disable"]) {
        (3, 3)
    } else if starts_with(command, &["components", "auto-update", "channel"])
        || starts_with(command, &["components", "auto-update", "schedule"])
    {
        (3, 4)
    } else {
        return None;
    };
    (command.len() >= identity_words && command.len() <= most).then_some(Shape {
        context_words: 0,
        identity_words,
        exact_removal: false,
    })
}
