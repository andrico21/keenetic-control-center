//! The completion the offline catalog gives when the router cannot.

extern crate alloc;

use alloc::collections::BTreeMap;

use kcc_catalog::Catalog;

use super::{Completion, Level, Source};

/// Completes `typed`, the command words of a line, and the word `partial` being typed
/// after them, from `catalog`'s grammar.
///
/// A keyword has the catalog's description of its path (a `no` form that of its command),
/// where the firmware line has one. Words are followed while each is a keyword the grammar
/// allows there; the first other word is a value, and nothing is offered after it.
pub(super) fn complete(catalog: &Catalog, typed: &[&str], partial: &str) -> Completion {
    let mut confirmed: Vec<&str> = Vec::new();
    loop {
        let next = catalog.next_words(&confirmed);
        let level = Level::new(
            next.arguments
                .iter()
                .map(|name| format!("{{{name}}}"))
                .collect::<Vec<_>>()
                .join(" | "),
            next.keywords
                .into_iter()
                .map(|keyword| {
                    let description = description(catalog, &confirmed, &keyword);
                    (keyword, description)
                })
                .collect::<BTreeMap<_, _>>(),
            false,
        );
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

/// The catalog's description of `keyword` after the command `words`; empty when it has
/// none.
fn description(catalog: &Catalog, words: &[&str], keyword: &str) -> String {
    let mut path = words.strip_prefix(&["no"]).unwrap_or(words).to_vec();
    path.push(keyword);
    catalog
        .description(&path.join(" "))
        .unwrap_or_default()
        .to_owned()
}

/// `words` as owned text.
fn words(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}
