//! Simulated access-list commands, stored the way KN-1811 on 5.1.10 keeps them.
//!
//! Each rule property is a line under its rule (`<action> disable`, `<action> description
//! <text>`, `<action> schedule <name>`), and `auto-delete` closes the list.
//! `rule <index> disable|description|schedule` (CLI manual 3.3.4) sets a property of the
//! rule at position `index`, counted from 0 among the list's permit and deny rules; the
//! `no` form clears that property only. `rule <index> order <new-index>` moves the rule
//! with its property lines; removing a rule removes them too; an unknown list or an
//! out-of-range position changes nothing. The captured order is `disable` before
//! `description`; where `schedule` goes and the `deny` spelling of a property line are
//! assumed.

use kcc_config::config_text::{Ast, Node, Token};

use super::tokens::{node_from_tokens, words};

/// The rule properties, in the order their lines follow a rule.
const PROPERTIES: [&str; 3] = ["disable", "description", "schedule"];

/// The line that closes a list which the router deletes once nothing uses it.
const AUTO_DELETE: &str = "auto-delete";

/// Applies an IPv4 access-list command; `false` leaves any other line to the leaf table.
pub(super) fn apply(ast: &mut Ast, command: &[String], negated: bool) -> bool {
    let [access_list, name, tail @ ..] = command else {
        return false;
    };
    if access_list != "access-list" {
        return false;
    }
    match tail {
        [rule, index, keyword, values @ ..] if rule == "rule" => {
            let Ok(position) = index.parse::<usize>() else {
                return false;
            };
            if keyword != "order" && !PROPERTIES.contains(&keyword.as_str()) {
                return false;
            }
            if let Some(list) = find(ast, name) {
                rule_command(list, position, (keyword, values), negated);
            }
            true
        }
        [keyword] if keyword == AUTO_DELETE => {
            let list = context(ast, name, negated);
            if let Some(found) = list {
                found.children.retain(|child| !is_auto_delete(child));
                if !negated && let Some(node) = node_from_words(tail) {
                    found.children.push(node);
                }
            }
            true
        }
        [action, second, ..] if is_action(action) && !is_property(second) => {
            if let Some(list) = context(ast, name, negated) {
                rule_line(list, tail, negated);
            }
            true
        }
        _ => false,
    }
}

/// The list `name`.
fn find<'ast>(ast: &'ast mut Ast, name: &str) -> Option<&'ast mut Node> {
    ast.nodes
        .iter_mut()
        .find(|node| words(&node.tokens) == ["access-list", name])
}

/// The list `name`, created for a positive command when it is missing.
fn context<'ast>(ast: &'ast mut Ast, name: &str, negated: bool) -> Option<&'ast mut Node> {
    if find(ast, name).is_none() {
        if negated {
            return None;
        }
        let node = node_from_words(&["access-list".to_owned(), name.to_owned()])?;
        ast.nodes.push(node);
    }
    find(ast, name)
}

/// Applies `rule <position> <keyword> <values>` to `list`.
fn rule_command(
    list: &mut Node,
    position: usize,
    (keyword, values): (&str, &[String]),
    negated: bool,
) {
    let mut groups = grouped(&mut list.children);
    let rules: Vec<usize> = rule_groups(&groups);
    match (rules.get(position), keyword, values, negated) {
        (Some(_), "order", [target], false) => {
            if let Ok(destination) = target.parse::<usize>() {
                reorder(&mut groups, (position, destination));
            }
        }
        (Some(&at), _, _, _) if keyword != "order" => {
            if let Some(group) = groups.get_mut(at) {
                set_property(group, keyword, (values, negated));
            }
        }
        (Some(_) | None, _, _, _) => {}
    }
    list.children = groups.into_iter().flatten().collect();
}

/// Sets or clears the `keyword` property line of the rule `group` (the rule line first).
fn set_property(group: &mut Vec<Node>, keyword: &str, (values, negated): (&[String], bool)) {
    let Some(action) = group
        .first()
        .and_then(|rule| words(&rule.tokens).first().cloned())
    else {
        return;
    };
    group.retain(|line| property_of(line) != Some(keyword));
    if negated {
        return;
    }
    let rank = |name: &str| PROPERTIES.iter().position(|known| *known == name);
    let at = group
        .iter()
        .skip(1)
        .take_while(|line| property_of(line).and_then(rank) < rank(keyword))
        .count()
        .saturating_add(1);
    let line: Vec<String> = [action, keyword.to_owned()]
        .into_iter()
        .chain(values.iter().cloned())
        .collect();
    if let Some(node) = node_from_words(&line) {
        group.insert(at.min(group.len()), node);
    }
}

/// Adds the rule `rule` to `list`, or removes it with its property lines.
///
/// An equal rule is left as it is; a rule that starts with `rule`'s words is replaced (the
/// simulator's identity rule for list lines), and a new rule goes before `auto-delete`.
fn rule_line(list: &mut Node, rule: &[String], negated: bool) {
    let mut groups = grouped(&mut list.children);
    let starts = |group: &Vec<Node>| {
        group
            .first()
            .is_some_and(|line| is_rule(line) && words(&line.tokens).starts_with(rule))
    };
    let equal = |group: &Vec<Node>| {
        group
            .first()
            .is_some_and(|line| is_rule(line) && words(&line.tokens) == rule)
    };
    if !negated && groups.iter().any(equal) {
        list.children = groups.into_iter().flatten().collect();
        return;
    }
    let first = groups.iter().position(starts);
    groups.retain(|group| !starts(group));
    if !negated && let Some(node) = node_from_words(rule) {
        let closing = groups
            .iter()
            .position(|group| group.first().is_some_and(is_auto_delete))
            .unwrap_or(groups.len());
        groups.insert(first.unwrap_or(closing).min(groups.len()), vec![node]);
    }
    list.children = groups.into_iter().flatten().collect();
}

/// Moves rule `from` so that it becomes rule `to`; out-of-range positions change nothing.
fn reorder(groups: &mut Vec<Vec<Node>>, (from, to): (usize, usize)) {
    let rules = rule_groups(groups);
    let (Some(&source), true) = (rules.get(from), to < rules.len()) else {
        return;
    };
    let moved = groups.remove(source);
    let remaining = rule_groups(groups);
    let insert_at = remaining
        .get(to)
        .copied()
        .unwrap_or_else(|| remaining.last().map_or(0, |last| last.saturating_add(1)));
    groups.insert(insert_at.min(groups.len()), moved);
}

/// The children of a list as groups: each rule with the property lines after it, every
/// other line alone.
fn grouped(children: &mut Vec<Node>) -> Vec<Vec<Node>> {
    let mut groups: Vec<Vec<Node>> = Vec::new();
    for child in children.drain(..) {
        let follows = property_of(&child).is_some()
            && groups
                .last()
                .and_then(|group| group.first())
                .is_some_and(is_rule);
        match groups.last_mut() {
            Some(group) if follows => group.push(child),
            Some(_) | None => groups.push(vec![child]),
        }
    }
    groups
}

/// The positions of the rule groups among `groups`.
fn rule_groups(groups: &[Vec<Node>]) -> Vec<usize> {
    groups
        .iter()
        .enumerate()
        .filter(|(_, group)| group.first().is_some_and(is_rule))
        .map(|(position, _)| position)
        .collect()
}

/// Whether `word` is a rule's decision.
fn is_action(word: &str) -> bool {
    word == "permit" || word == "deny"
}

/// Whether `word` names a rule property.
fn is_property(word: &str) -> bool {
    PROPERTIES.contains(&word)
}

/// Whether `line` is a permit or deny rule.
fn is_rule(line: &Node) -> bool {
    matches!(words(&line.tokens).as_slice(), [action, second, ..] if is_action(action) && !is_property(second))
}

/// The property a property line sets.
fn property_of(line: &Node) -> Option<&'static str> {
    match words(&line.tokens).as_slice() {
        [action, keyword, ..] if is_action(action) => {
            PROPERTIES.iter().copied().find(|known| known == keyword)
        }
        _ => None,
    }
}

/// Whether `line` is the list's `auto-delete`.
fn is_auto_delete(line: &Node) -> bool {
    words(&line.tokens) == [AUTO_DELETE]
}

/// The node of the line `line`.
fn node_from_words(line: &[String]) -> Option<Node> {
    let tokens: Vec<Token> = line.iter().map(|word| Token::Word(word.clone())).collect();
    node_from_tokens(&tokens)
}
