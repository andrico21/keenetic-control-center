//! The completion the offline catalog gives when the router cannot.

extern crate alloc;

use alloc::collections::BTreeMap;

use kcc_catalog::Catalog;

use super::{Completion, Level, Source};

/// Completes `typed`, the command words of a line, and the word `partial` being typed
/// after them, from `catalog`'s grammar.
///
/// The catalog carries no description, so none is given. Words are followed while each is
/// a keyword the grammar allows there; the first other word is a value, and nothing is
/// offered after it.
pub(super) fn complete(catalog: &Catalog, typed: &[&str], partial: &str) -> Completion {
    let mut confirmed: Vec<&str> = Vec::new();
    loop {
        let next = catalog.next_words(&confirmed);
        let level = Level {
            hint: next
                .arguments
                .iter()
                .map(|name| format!("{{{name}}}"))
                .collect::<Vec<_>>()
                .join(" | "),
            command: next
                .keywords
                .into_iter()
                .map(|keyword| (keyword, String::new()))
                .collect::<BTreeMap<_, _>>(),
        };
        match typed.get(confirmed.len()) {
            Some(word) if level.command.contains_key(*word) => confirmed.push(word),
            Some(_) => {
                return Completion::new(Source::Catalog, words(&confirmed), &level, "", true);
            }
            None => {
                return Completion::new(Source::Catalog, words(&confirmed), &level, partial, false);
            }
        }
    }
}

/// `words` as owned text.
fn words(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}
