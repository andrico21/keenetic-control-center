//! Value-free inventory of a running configuration: its families and their line counts.
//!
//! A family is named by keywords only: the first word of a top-level command; for the
//! parents `ip`, `ipv6`, `service`, `crypto` and `object-group` also the second word when it
//! is a keyword; for `interface` the interface type, which is its name without digits
//! (`interface Bridge`, `interface WifiMaster/AccessPoint`, `interface
//! GigabitEthernet/port` for a switch port). Names, addresses and every other argument
//! never reach a family name.

use alloc::collections::BTreeMap;

use kcc_config::config_text::{Node, ParseError, Token, parse};

/// Top-level commands whose second word is a keyword naming a sub-family.
const KEYWORD_PARENTS: &[&str] = &["ip", "ipv6", "service", "crypto", "object-group"];

/// The lines of one family.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct Family {
    /// Top-level commands of the family.
    pub items: usize,
    /// Configuration lines: the top-level commands and every line nested below them.
    pub lines: usize,
}

/// Whether `word` reads as a configuration keyword (lowercase letters, digits, `-`).
fn keyword(word: &str) -> bool {
    word.bytes()
        .next()
        .is_some_and(|first| first.is_ascii_lowercase())
        && word
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// The plain word of `token`; `None` for an `ns3` payload.
fn word(token: &Token) -> Option<&str> {
    match token {
        Token::Word(text) => Some(text),
        Token::Ns3(_) | _ => None,
    }
}

/// The interface type of the interface `name`: the name without digits, a trailing `/`
/// read as a switch port; `None` for a name that is not a firmware interface id.
fn interface_type(name: &str) -> Option<String> {
    if !name
        .bytes()
        .next()
        .is_some_and(|first| first.is_ascii_uppercase())
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'/')
    {
        return None;
    }
    let kind: String = name
        .chars()
        .filter(|letter| !letter.is_ascii_digit())
        .collect();
    Some(
        kind.strip_suffix('/')
            .map_or_else(|| kind.clone(), |port| format!("{port}/port")),
    )
}

/// The family of a top-level command with `tokens`.
#[inline]
#[must_use]
pub fn family(tokens: &[Token]) -> String {
    let mut words = tokens.iter().map(word);
    let Some(Some(first)) = words.next() else {
        return "<unnamed>".to_owned();
    };
    if !keyword(first) {
        return "<unnamed>".to_owned();
    }
    let second = words.next().flatten();
    match second {
        Some(name) if first == "interface" => interface_type(name).map_or_else(
            || "interface".to_owned(),
            |kind| format!("interface {kind}"),
        ),
        Some(next) if KEYWORD_PARENTS.contains(&first) && keyword(next) => {
            format!("{first} {next}")
        }
        Some(_) | None => first.to_owned(),
    }
}

/// The number of lines `node` spans: itself and every line nested below it.
fn lines(node: &Node) -> usize {
    node.children
        .iter()
        .map(lines)
        .fold(1, usize::saturating_add)
}

/// Every family of the configuration `text` with its line counts; comment and header
/// lines belong to no family.
///
/// # Errors
///
/// [`ParseError`] when `kcc-config` cannot parse `text`.
#[inline]
pub fn families(text: &str) -> Result<BTreeMap<String, Family>, ParseError> {
    let ast = parse(text)?;
    let mut found: BTreeMap<String, Family> = BTreeMap::new();
    for node in &ast.nodes {
        let entry = found.entry(family(&node.tokens)).or_default();
        entry.items = entry.items.saturating_add(1);
        entry.lines = entry.lines.saturating_add(lines(node));
    }
    Ok(found)
}

/// The number of configuration lines of `text`: every non-empty line that is no comment.
#[inline]
#[must_use]
pub fn configuration_lines(text: &str) -> usize {
    text.lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('!')
        })
        .count()
}

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "a test fails by panicking and is not rendered API documentation"
)]
mod tests {
    use super::*;

    #[test]
    fn families_name_keywords_and_interface_types_only() -> Result<(), ParseError> {
        let text = "interface GigabitEthernet0/Vlan2\n description planted-name\n!\n\
            interface GigabitEthernet0/1\n up\n!\nip route 192.0.2.0 255.255.255.0 Bridge0\n\
            ip static planted-name Bridge0\nuser planted-user\n tag cli\n!\n";

        let found = families(text)?;

        let named: Vec<(&str, usize, usize)> = found
            .iter()
            .map(|(name, family)| (name.as_str(), family.items, family.lines))
            .collect();
        assert_eq!(
            named,
            [
                ("interface GigabitEthernet/Vlan", 1, 2),
                ("interface GigabitEthernet/port", 1, 2),
                ("ip route", 1, 1),
                ("ip static", 1, 1),
                ("user", 1, 2)
            ]
        );
        assert_eq!(configuration_lines(text), 8);
        Ok(())
    }
}
