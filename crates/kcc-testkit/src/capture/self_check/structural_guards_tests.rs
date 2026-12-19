//! The guards of the exemption for a short name spelled like a command word.
//!
//! Only a valid JSON file has its firmware keys blanked, and what is left of it is read as the
//! strict check reads a whole text, percent escapes included.
//!
//! The key words come from the offline command catalog at run time and the data words are
//! built at run time; no message carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use super::{
    leak_tests::{identifier, leak_in},
    structural_tests::{command_word, data_word},
};
use crate::anonymize::IdentifierKind;

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// `word` with every character written as a percent escape.
fn escaped(word: &str) -> String {
    let parts: Vec<String> = word.bytes().map(|byte| format!("%{byte:02x}")).collect();
    parts.concat()
}

/// A `.json` file that is not valid JSON is read as a whole text: a short name stays a leak
/// there although a command word is its key.
///
/// # Panics
///
/// Panics when a malformed file passes.
#[test]
fn a_malformed_json_file_is_read_as_a_whole_text() -> TestResult {
    let word = command_word(4..=5)?;
    let names = [identifier(&word, IdentifierKind::Host)];
    let valid = format!("{{\"zz\": {{\"{word}\": 1}}}}");
    assert_eq!(leak_in(&valid, &names)?, None, "the valid file was refused");
    for (case, content) in [
        ("trailing comma", format!("{{\"zz\": {{\"{word}\": 1,}}}}")),
        ("two documents", format!("{valid}{valid}")),
        ("byte order mark", format!("\u{feff}{valid}")),
        ("truncated", format!("{{\"zz\": {{\"{word}\": 1")),
    ] {
        assert_eq!(
            leak_in(&content, &names)?,
            Some(IdentifierKind::Host),
            "{case}: a malformed file passed"
        );
    }
    Ok(())
}

/// A short name written with percent escapes in a value is found beside a firmware key, as it
/// is found without one.
///
/// # Panics
///
/// Panics when such a value passes.
#[test]
fn a_percent_encoded_name_in_a_value_is_a_leak_beside_a_firmware_key() -> TestResult {
    let key = command_word(4..=5)?;
    let name = data_word()?;
    let names = [identifier(&name, IdentifierKind::Host)];
    let (head, tail) = name.split_at(1);
    for (case, value) in [
        ("whole", escaped(&name)),
        ("first letter", format!("{}{tail}", escaped(head))),
        (
            "in a url",
            format!("http://192.0.2.1/?q={}", escaped(&name)),
        ),
    ] {
        let content = format!("{{\"zz\": {{\"{key}\": 1, \"note\": \"{value}\"}}}}");
        assert_eq!(
            leak_in(&content, &names)?,
            Some(IdentifierKind::Host),
            "{case}: an escaped name passed"
        );
    }
    Ok(())
}
