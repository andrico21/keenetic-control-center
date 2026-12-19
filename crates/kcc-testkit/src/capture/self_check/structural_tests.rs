//! A short generic name that is spelled like a key of the firmware's command language is no
//! leak where it is that key; everywhere else, and for every other identifier, it still is.
//!
//! The key words come from the offline command catalog at run time and the data words are
//! built at run time; no message carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::{error::Error, ops::RangeInclusive};

use serde_json::json;

use super::leak_tests::{identifier, leak_in};
use crate::{anonymize::IdentifierKind, capture::fidelity::keyed::command_words};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// The names an owner chooses: each is a short generic name when it has four or five letters.
const NAME_KINDS: [IdentifierKind; 4] = [
    IdentifierKind::Host,
    IdentifierKind::Ssid,
    IdentifierKind::User,
    IdentifierKind::Schedule,
];

/// A lowercase word of the firmware's command language with a length in `lengths`.
pub(super) fn command_word(lengths: RangeInclusive<usize>) -> Result<String, Box<dyn Error>> {
    command_words()
        .iter()
        .find(|word| {
            lengths.contains(&word.len()) && word.chars().all(|letter| letter.is_ascii_lowercase())
        })
        .cloned()
        .ok_or_else(|| "the catalog has no such word".into())
}

/// A word of the command language of at most five characters that holds a digit and a letter.
pub(super) fn mixed_command_word() -> Result<String, Box<dyn Error>> {
    command_words()
        .iter()
        .find(|word| {
            word.len() <= 5
                && word.chars().any(|character| character.is_ascii_digit())
                && word
                    .chars()
                    .any(|character| character.is_ascii_alphabetic())
        })
        .cloned()
        .ok_or_else(|| "the catalog has no such word".into())
}

/// A four-letter word that no command of the firmware has.
pub(super) fn data_word() -> Result<String, Box<dyn Error>> {
    let word: String = ['q', 'z', 'x', 'j'].into_iter().collect();
    if command_words().contains(&word) {
        return Err("the catalog has the data word".into());
    }
    Ok(word)
}

/// A document with `word` as a key of its inner object, pretty-printed as a capture writes it.
pub(super) fn keyed(word: &str) -> Result<String, Box<dyn Error>> {
    Ok(serde_json::to_string_pretty(
        &json!({"zz": {word: {"enable": true}}}),
    )?)
}

/// A short generic name equal to a key of the command language is no leak as that key, in
/// the pretty form a capture is written in, compact, and with a space before the colon.
///
/// # Panics
///
/// Panics when such a key is refused.
#[test]
fn a_short_name_equal_to_a_firmware_key_is_no_leak_as_a_key() -> TestResult {
    for lengths in [4..=4, 5..=5] {
        let word = command_word(lengths)?;
        let compact = json!({"zz": {word.clone(): {"enable": true}}}).to_string();
        let spaced = format!("{{\"zz\": {{\"{word}\" : {{\"enable\": true}}}}}}");
        for kind in NAME_KINDS {
            for (form, content) in [
                ("pretty", keyed(&word)?),
                ("compact", compact.clone()),
                ("spaced", spaced.clone()),
            ] {
                assert_eq!(
                    leak_in(&content, &[identifier(&word, kind)])?,
                    None,
                    "{kind}, {form}, {} letters: a firmware key was refused",
                    word.len()
                );
            }
        }
    }
    Ok(())
}

/// A firmware key that follows a string with an escaped quote is still skipped.
///
/// # Panics
///
/// Panics when such a key is refused.
#[test]
fn a_firmware_key_after_an_escaped_quote_is_no_leak() -> TestResult {
    let word = command_word(4..=5)?;
    let content = format!("{{\"note\": \"he said \\\"hi\", \"{word}\": 1}}");
    assert_eq!(
        leak_in(&content, &[identifier(&word, IdentifierKind::Host)])?,
        None,
        "a firmware key after an escaped quote was refused"
    );
    Ok(())
}

/// The same word as a value, whole or among other words, is still a leak.
///
/// # Panics
///
/// Panics when a value passes.
#[test]
fn the_same_word_as_a_value_is_still_a_leak() -> TestResult {
    let word = command_word(4..=5)?;
    let names = [identifier(&word, IdentifierKind::Host)];
    let escaped = format!("{{\"a\": \"he said \\\"{word}\\\": ok\"}}");
    for (case, content) in [
        (
            "under another key",
            json!({"zz": {"note": word}}).to_string(),
        ),
        (
            "under its own spelling",
            json!({"zz": {&word: &word}}).to_string(),
        ),
        ("in a list", json!({"zz": [word]}).to_string()),
        (
            "among words",
            json!({"zz": {"note": format!("see {word} here")}}).to_string(),
        ),
        ("beside an escaped quote and a colon", escaped),
    ] {
        assert_eq!(
            leak_in(&content, &names)?,
            Some(IdentifierKind::Host),
            "{case}: a value passed"
        );
    }
    Ok(())
}

/// A key that no command of the firmware has, or that is spelled in another case, is data:
/// the name is a leak there.
///
/// # Panics
///
/// Panics when such a key passes.
#[test]
fn a_short_name_as_a_key_that_is_not_a_command_word_is_a_leak() -> TestResult {
    let data = data_word()?;
    assert_eq!(
        leak_in(&keyed(&data)?, &[identifier(&data, IdentifierKind::Host)])?,
        Some(IdentifierKind::Host),
        "a key nobody defines passed"
    );
    let word = command_word(4..=5)?;
    assert_eq!(
        leak_in(
            &keyed(&word.to_uppercase())?,
            &[identifier(&word, IdentifierKind::Host)]
        )?,
        Some(IdentifierKind::Host),
        "a command word in another case passed"
    );
    Ok(())
}

/// A name of six characters is a leak as a key, command word or not, and so is a short one that
/// holds a digit.
///
/// # Panics
///
/// Panics when such a key passes.
#[test]
fn longer_and_less_generic_names_are_leaks_as_keys() -> TestResult {
    let long = command_word(6..=6)?;
    let mixed = mixed_command_word()?;
    for word in [long, mixed] {
        assert_eq!(
            leak_in(&keyed(&word)?, &[identifier(&word, IdentifierKind::Host)])?,
            Some(IdentifierKind::Host),
            "a command word that is not a short generic name passed"
        );
    }
    Ok(())
}

/// A secret or a serial of four letters that is spelled like a command word is a leak as a
/// key: only names are exempt.
///
/// # Panics
///
/// Panics when such a key passes.
#[test]
fn a_secret_or_a_serial_is_a_leak_as_a_key() -> TestResult {
    let word = command_word(4..=5)?;
    for kind in [IdentifierKind::Secret, IdentifierKind::Serial] {
        assert_eq!(
            leak_in(&keyed(&word)?, &[identifier(&word, kind)])?,
            Some(kind),
            "{kind}: a key passed"
        );
    }
    Ok(())
}
