//! The 5.2 additions of the simulator's CLI grammar: the PPPoE Host-Uniq tag of an interface
//! and the profile imports of the OpenVPN and WireGuard interfaces.
//!
//! No capture holds either line, so both are assumed: the tag is the plain `pppoe host-uniq`
//! member of the interface, and an import is an action the router answers by making the
//! interface from the profile it fetched, down, with nothing of the profile's address kept.

use kcc_config::config_text::{Ast, Token};

use super::{
    rules::{LeafRule, leaf},
    tokens::{node_from_tokens, words},
};

/// The leaves beneath `interface <name>` the 5.2 firmware adds.
pub(super) const PPPOE_RULES: &[LeafRule] = &[leaf(&["pppoe", "host-uniq"], 2, Some(3), 2)];

/// What an import of each kind leaves of the interface it makes: nothing of an OpenVPN profile
/// that the configuration shows, and the listen port of a WireGuard one.
fn imported(kind: &str) -> Option<Vec<&'static [&'static str]>> {
    match kind {
        "openvpn" => Some(Vec::new()),
        "wireguard" => Some(vec![&["wireguard", "listen-port", "51820"]]),
        _ => None,
    }
}

/// Applies `interface <name> openvpn|wireguard import <url>`.
///
/// The interface is made anew, down, replacing every line of one of that name. The URL is read and
/// dropped: nothing keeps it. `false` leaves any other line to the leaf table.
pub(super) fn apply(ast: &mut Ast, command: &[String], negated: bool) -> bool {
    let [interface, name, kind, import, _url] = command else {
        return false;
    };
    if negated || interface != "interface" || import != "import" {
        return false;
    }
    let Some(leaves) = imported(kind) else {
        return false;
    };
    let context: Vec<Token> = ["interface", name.as_str()]
        .into_iter()
        .map(|word| Token::Word(word.to_owned()))
        .collect();
    let Some(mut node) = node_from_tokens(&context) else {
        return false;
    };
    for line in leaves {
        let tokens: Vec<Token> = line
            .iter()
            .map(|word| Token::Word((*word).to_owned()))
            .collect();
        match node_from_tokens(&tokens) {
            Some(child) => node.children.push(child),
            None => return false,
        }
    }
    ast.nodes
        .retain(|candidate| words(&candidate.tokens) != words(&context));
    ast.nodes.push(node);
    true
}
