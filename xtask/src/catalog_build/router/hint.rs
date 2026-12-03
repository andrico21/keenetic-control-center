//! A router syntax hint (`mode (slaac | dhcp)`, `rule {index} [{schedule}]`) read as the
//! manuals' synopsis grammar, and the argument types it names.

use alloc::collections::BTreeMap;

use super::super::{Grammar, ValueType, inferred_value_type, parse_synopsis};

/// Why a hint gives no synopsis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Problem {
    /// The hint ends in `...`: the router elides further forms.
    Elided,
    /// The hint is not in the synopsis grammar.
    Unparsed,
    /// An argument or keyword is not a plain name.
    UncleanName,
}

impl Problem {
    /// The warning stored in the command record.
    pub(super) const fn warning(self) -> &'static str {
        match self {
            Self::Elided => "router hint elides further forms",
            Self::Unparsed => "router hint is not in the synopsis grammar",
            Self::UncleanName => "router hint has a name that is not a plain word",
        }
    }
}

/// Word fragments that make a placeholder name a secret: the value is a credential.
const SECRET_PARTS: [&str; 22] = [
    "password",
    "passwd",
    "pwd",
    "pass",
    "passphrase",
    "secret",
    "psk",
    "token",
    "credential",
    "credentials",
    "key",
    "apikey",
    "pin",
    "puk",
    "otp",
    "community",
    "private",
    "preshared",
    "cert",
    "hash",
    "auth",
    "signature",
];

/// The one placeholder name that carries a public value although it names a key.
const PUBLIC_KEY: &str = "public-key";

/// Reads `hint` in the manuals' synopsis grammar, after turning `{name}` into the manual's
/// argument marker.
///
/// # Errors
///
/// Returns the [`Problem`] that keeps the hint from being a synopsis.
pub(super) fn grammar(hint: &str) -> Result<Grammar, Problem> {
    if hint.contains("...") {
        return Err(Problem::Elided);
    }
    let converted = hint.replace('{', "\u{2039}").replace('}', "\u{203a}");
    let parsed = parse_synopsis(&converted).ok_or(Problem::Unparsed)?;
    if names(&parsed).iter().all(|name| plain(name)) {
        Ok(parsed)
    } else {
        Err(Problem::UncleanName)
    }
}

/// Every argument name and keyword literal of a grammar, in order.
fn names(grammar: &Grammar) -> Vec<&str> {
    match grammar {
        Grammar::Sequence(nodes) | Grammar::Alternative(nodes) => {
            nodes.iter().flat_map(names).collect()
        }
        Grammar::Optional(node) | Grammar::Group(node) => names(node),
        Grammar::Argument(name) | Grammar::Keyword(name) => vec![name.as_str()],
    }
}

/// A word of letters, digits, `-`, `_` and `.`.
fn plain(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
}

/// The argument names of a grammar, each once.
pub(super) fn argument_names(grammar: &Grammar) -> Vec<String> {
    let mut found = Vec::<String>::new();
    collect_arguments(grammar, &mut found);
    found
}

/// Appends the argument names not yet in `found`.
fn collect_arguments(grammar: &Grammar, found: &mut Vec<String>) {
    match grammar {
        Grammar::Sequence(nodes) | Grammar::Alternative(nodes) => {
            for node in nodes {
                collect_arguments(node, found);
            }
        }
        Grammar::Optional(node) | Grammar::Group(node) => collect_arguments(node, found),
        Grammar::Argument(name) => {
            if !found.contains(name) {
                found.push(name.clone());
            }
        }
        Grammar::Keyword(_) => {}
    }
}

/// Whether a placeholder name stands for a credential.
pub(super) fn is_secret_name(name: &str) -> bool {
    name != PUBLIC_KEY
        && name
            .split(['-', '_'])
            .any(|part| SECRET_PARTS.contains(&part.to_ascii_lowercase().as_str()))
}

/// The type tag of a manual argument, when it is one a router name can inherit: a keyword
/// set belongs to its command and is never inherited.
const fn tag(value: &ValueType) -> Option<&'static str> {
    match value {
        ValueType::String | ValueType::Filename => Some("String"),
        ValueType::Integer => Some("Integer"),
        ValueType::IpAddress => Some("IpAddress"),
        ValueType::IpMask => Some("IpMask"),
        ValueType::IpAddressMask => Some("IpAddressMask"),
        ValueType::MacAddress => Some("MacAddress"),
        ValueType::Interface => Some("Interface"),
        ValueType::ObjectName => Some("ObjectName"),
        ValueType::Password => Some("Password"),
        ValueType::Boolean | ValueType::Keyword(_) => None,
    }
}

/// The type a tag stands for.
fn from_tag(tag_name: &str) -> Option<ValueType> {
    Some(match tag_name {
        "String" => ValueType::String,
        "Integer" => ValueType::Integer,
        "IpAddress" => ValueType::IpAddress,
        "IpMask" => ValueType::IpMask,
        "IpAddressMask" => ValueType::IpAddressMask,
        "MacAddress" => ValueType::MacAddress,
        "Interface" => ValueType::Interface,
        "ObjectName" => ValueType::ObjectName,
        "Password" => ValueType::Password,
        _ => return None,
    })
}

/// Argument types the manual-derived commands agree on, by argument name.
#[derive(Debug, Default)]
pub(super) struct Evidence {
    /// The tag every use of the name carries, or `None` once two uses disagree.
    by_name: BTreeMap<String, Option<&'static str>>,
}

impl Evidence {
    /// Records one manual argument.
    pub(super) fn learn(&mut self, name: &str, value: &ValueType) {
        let seen = tag(value);
        let _kept: &mut Option<&'static str> = self
            .by_name
            .entry(name.to_owned())
            .and_modify(|known| {
                if *known != seen {
                    *known = None;
                }
            })
            .or_insert(seen);
    }

    /// The type of a router placeholder: a secret name is a `Password`; a name every
    /// manual use types alike has that type; any other name takes the manual parser's own
    /// fallback (`Interface`, `Integer` or unconstrained `String`).
    pub(super) fn type_of(&self, name: &str) -> ValueType {
        if is_secret_name(name) {
            return ValueType::Password;
        }
        self.by_name
            .get(name)
            .copied()
            .flatten()
            .and_then(from_tag)
            .unwrap_or_else(|| inferred_value_type(name))
    }
}
