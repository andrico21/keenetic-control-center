//! Simulated `dns-proxy route object-group` commands.
//!
//! A route is keyed by its domain list and its interface, as the catalog's `no` form
//! (`no route [object-group <group>] [<interface>]`) names it: an addition replaces the
//! route of the same list and interface, a removal naming an interface removes that route
//! only, one naming the list alone every route of the list. Whether KN-1811 replaces a
//! second addition of the same key is assumed.

use core::net::IpAddr;

use kcc_config::config_text::{Ast, Node, Token};

use super::tokens::{node_from_tokens, starts_with, words};

/// The words before a route's list.
const PREFIX: [&str; 3] = ["dns-proxy", "route", "object-group"];

/// Applies a route command; `false` leaves any other line to the leaf table.
///
/// The command is the global `dns-proxy route object-group ...` or the same words under
/// `ip policy <name>`, which keeps its routes in the policy's context.
pub(super) fn apply(ast: &mut Ast, command: &[String], negated: bool) -> bool {
    if let [ip, policy, name, route @ ..] = command
        && ip == "ip"
        && policy == "policy"
        && starts_with(route, &PREFIX)
    {
        let context =
            [ip.as_str(), policy.as_str(), name.as_str()].map(|word| Token::Word(word.to_owned()));
        let position = ast.nodes.iter().position(|node| node.tokens == context);
        let Some(index) = position.or_else(|| {
            let node = node_from_tokens(&context)?;
            ast.nodes.push(node);
            ast.nodes.len().checked_sub(1)
        }) else {
            return false;
        };
        let Some(context_node) = ast.nodes.get_mut(index) else {
            return false;
        };
        return apply_to(&mut context_node.children, route, negated);
    }
    apply_to(&mut ast.nodes, command, negated)
}

/// Applies a route command to the sibling list `nodes`.
fn apply_to(nodes: &mut Vec<Node>, command: &[String], negated: bool) -> bool {
    if !starts_with(command, &PREFIX) {
        return false;
    }
    let Some((group, interface)) = key(command) else {
        return false;
    };
    nodes.retain(|node| {
        let stored = words(&node.tokens);
        !(starts_with(&stored, &PREFIX)
            && key(&stored).is_some_and(|(listed, through)| {
                listed == group && ((negated && interface.is_none()) || through == interface)
            }))
    });
    if !negated {
        let tokens: Vec<Token> = command.iter().cloned().map(Token::Word).collect();
        let Some(node) = node_from_tokens(&tokens) else {
            return false;
        };
        nodes.push(node);
    }
    true
}

/// The list and the interface of the route words `command`.
///
/// The target words follow the list before `auto` and `reject`; two are a gateway and an
/// interface, one is a gateway when it is an IP address and an interface otherwise.
fn key(command: &[String]) -> Option<(&str, Option<&str>)> {
    let (group, rest) = command.get(PREFIX.len()..)?.split_first()?;
    let targets: Vec<&str> = rest
        .iter()
        .map(String::as_str)
        .take_while(|word| !matches!(*word, "auto" | "reject"))
        .collect();
    let interface = match targets.as_slice() {
        [] => None,
        [single] => single.parse::<IpAddr>().is_err().then_some(*single),
        [_, through] => Some(*through),
        _ => return None,
    };
    Some((group.as_str(), interface))
}
