//! The settling loop at its edges.
//!
//! A change that keeps the text's length, a key a later rule changes, a configuration line read
//! as the self-check reads it, and a name that only starts like an alias. Planted values are
//! built at run time.

use serde_json::json;

use super::{config, key, settle};
use crate::anonymize::{
    Anonymizer, PLACEHOLDER,
    shapes::{Tokens, redact},
};

/// A round that rewrites the text into another of the same length is a change: the rewritten
/// text is kept and settled, not the one before it.
///
/// # Panics
///
/// Panics when the loop loses the rewrite.
#[test]
fn a_change_that_keeps_the_length_is_a_change() {
    assert_eq!(
        settle(
            "ab".to_owned(),
            |text| text.replace('a', "c"),
            str::to_owned
        )
        .as_deref(),
        Ok("cb"),
        "the shape rules rewrite"
    );
    assert_eq!(
        settle("ab".to_owned(), str::to_owned, |text| text
            .replace('a', "c"))
        .as_deref(),
        Ok("cb"),
        "the learned names rewrite"
    );
}

/// A key that a later rule changes is settled like any other text: a run glued to an address
/// becomes a token once the address is rewritten, and is replaced.
///
/// # Panics
///
/// Panics when the key is left as the shape rules would still change it.
#[test]
fn a_key_that_an_address_makes_a_token_is_settled() {
    let mut anonymizer = Anonymizer::new();
    let glued = format!("Zq7{}{}.1.2.3", "k".repeat(26), 10_u8);
    let written = key(&mut anonymizer, &glued).unwrap_or_default();
    assert!(
        written.contains(PLACEHOLDER),
        "the run an address made a token is replaced"
    );
    assert_eq!(
        redact(&written, Tokens::Redact),
        written,
        "the key is a fixed point"
    );
}

/// A PEM header without an end in a configuration takes the rest of its own line, as the
/// self-check reads a file, and not the lines after it.
///
/// # Panics
///
/// Panics when a later line is changed.
#[test]
fn an_unterminated_pem_header_does_not_eat_the_next_lines() {
    let printed = format!(
        "interface Bridge0\n description {}BEGIN note\n ip address 192.0.2.1\n",
        "-----"
    );
    assert_eq!(
        config(&Anonymizer::new(), &printed).as_deref(),
        Ok(
            format!("interface Bridge0\n description {PLACEHOLDER}\n ip address 192.0.2.1\n")
                .as_str()
        ),
        "the header is replaced, the line after it is kept"
    );
}

/// A name that only starts like an alias (`user-1a`) is a real name: it is listed among the
/// identifiers and replaced in a later round, here where the alias of another name spells it.
///
/// # Panics
///
/// Panics when the name is not listed or the alias that spells it is written.
#[test]
fn a_name_that_starts_like_an_alias_is_replaced_in_a_later_round() {
    let mut anonymizer = Anonymizer::new();
    let (first, second) = (format!("planted-user-{}", 61_u8), format!("user-{}a", 1_u8));
    for name in [&first, &second] {
        assert!(
            anonymizer
                .json(&json!({"user": {name: {"tag": ["cli"]}}}))
                .is_ok(),
            "learning"
        );
    }
    assert!(
        anonymizer
            .identifiers()
            .iter()
            .any(|identifier| identifier.value == second),
        "the name is listed"
    );
    assert_eq!(
        anonymizer.text(&format!("{first}a")).as_deref(),
        Ok("user-2"),
        "the first name becomes `user-1`, which with the letter after it spells the second name"
    );
}
