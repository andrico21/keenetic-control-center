//! Which commands lead with a parenthesised context word.

use super::{Definition, Grammar, command_forms};

/// A definition of `path` whose manual synopsis leads with the group `(first)` and then names
/// `second` and one argument.
fn parenthesised(path: &str, first: &str, second: &str) -> Vec<Definition> {
    vec![Definition {
        path: path.to_owned(),
        synopsis: Some(Grammar::Sequence(vec![
            Grammar::Group(Box::new(Grammar::Keyword(first.to_owned()))),
            Grammar::Keyword(second.to_owned()),
            Grammar::Argument("name".to_owned()),
        ])),
    }]
}

/// The booking's leading `(ndns)` group is the word `ndns`; the same shape on a command that
/// is not listed is not a form, so no other secret-bearing command is widened.
#[test]
fn only_a_listed_command_leads_with_a_parenthesised_context_word() {
    assert!(
        command_forms(
            &parenthesised("ndns book-name", "ndns", "book-name"),
            "ndns book-name"
        )
        .is_some()
    );
    assert!(command_forms(&parenthesised("alpha beta", "alpha", "beta"), "alpha beta").is_none());
}
