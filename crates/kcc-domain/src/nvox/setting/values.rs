//! The values of an option's line: each bounded and spelled before a request is built.

use kcc_catalog::Command;
use serde_json::{Map, Value, json};

use super::super::{arg::Arg, line, spec::Spec};
use crate::{Result, cli_token};

/// The values of a line: what it carries, how it is sent and what its request holds.
#[derive(Default)]
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the built line is private to the option planners beside it, which read every member"
)]
pub(super) struct Built {
    /// The words the running configuration prints after the option's words.
    pub(super) shown: Vec<String>,
    /// The words of the line after the option's words, quoted where a value is free text.
    pub(super) sent: Vec<String>,
    /// The request body.
    pub(super) body: Map<String, Value>,
    /// The values of the arguments that take one, in order.
    pub(super) values: Vec<String>,
}

/// The longest keyword a line carries when the catalog lists none.
const WORD: usize = 64;

/// The values `values` of the arguments of `spec`, checked and spelled.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] naming the argument that is missing, surplus, out of its
/// bounds or not a keyword of the catalog, and [`DomainError::InvalidCliToken`] for a word that is
/// not one plain CLI word.
pub(super) fn build(spec: &Spec, command: &Command, values: &[String]) -> Result<Built> {
    if values.len() != spec.values().count() {
        return Err(line::invalid("value"));
    }
    let mut next = values.iter();
    let mut built = Built::default();
    for arg in spec.args {
        let (name, shown, sent, json) = match *arg {
            Arg::Literal(word) => {
                built.shown.push(word.to_owned());
                built.sent.push(word.to_owned());
                continue;
            }
            Arg::Secret { name: _ } => return Err(line::invalid("value")),
            Arg::Number { name, min, max } => {
                let raw = next.next().ok_or_else(|| line::invalid(name))?;
                let number: u32 = raw
                    .parse()
                    .ok()
                    .filter(|number| (min..=max).contains(number))
                    .ok_or_else(|| line::invalid(name))?;
                (name, number.to_string(), number.to_string(), json!(number))
            }
            Arg::Token { name, max } => {
                let raw = next.next().ok_or_else(|| line::invalid(name))?;
                if raw.len() > max {
                    return Err(line::invalid(name));
                }
                let word = cli_token::token(raw)?;
                (name, word.to_owned(), word.to_owned(), json!(word))
            }
            Arg::Text { name, max } => {
                let raw = next.next().ok_or_else(|| line::invalid(name))?;
                if raw.is_empty() || raw.len() > max {
                    return Err(line::invalid(name));
                }
                (name, raw.clone(), cli_token::quoted_text(raw)?, json!(raw))
            }
            Arg::Word { name } => {
                let raw = next.next().ok_or_else(|| line::invalid(name))?;
                let word = keyword(command, name, raw)?;
                (name, word.clone(), word.clone(), json!(word))
            }
        };
        built.values.push(shown.clone());
        built.shown.push(shown);
        built.sent.push(sent);
        drop(built.body.insert(name.to_owned(), json));
    }
    Ok(built)
}

/// The keyword `raw` names in `command`'s argument `name`, spelled as the catalog spells it.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a word the catalog does not list, and
/// [`DomainError::InvalidCliToken`] for a word that is not one plain CLI word.
fn keyword(command: &Command, name: &str, raw: &str) -> Result<String> {
    let listed = command
        .arguments
        .get(name)
        .map_or(&[][..], |argument| argument.values.as_slice());
    if listed.is_empty() {
        let word = cli_token::token(raw).map(str::to_owned)?;
        return if word.len() > WORD {
            Err(line::invalid(name))
        } else {
            Ok(word)
        };
    }
    listed
        .iter()
        .find(|candidate| candidate.eq_ignore_ascii_case(raw))
        .cloned()
        .ok_or_else(|| line::invalid(name))
}
