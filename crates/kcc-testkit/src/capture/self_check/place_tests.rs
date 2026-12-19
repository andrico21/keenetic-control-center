//! Where a refused hit sits in its file: inside a key, a value or both, the key path, whether
//! that key is a word of the command catalog, and why the exemption of a firmware key did not
//! apply.
//!
//! The words of the command language come from the offline catalog at run time and the data
//! words are built at run time; no message carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::{Value, json};
use tempfile::TempDir;

use super::{
    hits::LeakHit,
    leak_tests::identifier,
    self_check,
    structural_tests::{command_word, data_word, keyed, mixed_command_word},
};
use crate::{
    anonymize::{Identifier, IdentifierKind, vocabulary::Vocabulary},
    capture::{CaptureError, Rendered, fidelity::keyed::command_words},
};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// The hits of a refused file and the text `kcc-capture` prints for them.
pub(super) type Refusal = (Vec<LeakHit>, String);

/// The refusal of the file `name` holding `content`, or `None` when the file passes.
pub(super) fn refusal(
    name: &str,
    content: &str,
    identifiers: &[Identifier],
) -> Result<Option<Refusal>, Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let rendered = Rendered {
        directory: "capture".to_owned(),
        files: [(name.to_owned(), content.to_owned())].into(),
        manifest: json!({"items": [{"name": "item", "file": name}]}),
        identifiers: identifiers.to_vec(),
        sources: Vec::new(),
        vocabulary: Vocabulary::default(),
    };
    let directory = rendered.write(scratch.path())?;
    match self_check(&directory, &rendered) {
        Ok(()) => Ok(None),
        Err(error) => {
            let text = error.to_string();
            match error {
                CaptureError::IdentifierLeaked {
                    item,
                    kind: _,
                    hits,
                } if item == name => Ok(Some((hits, text))),
                CaptureError::Rci(_)
                | CaptureError::SerialMissing
                | CaptureError::SerialNotAllowed
                | CaptureError::Io(_)
                | CaptureError::IdentifierLeaked {
                    item: _,
                    kind: _,
                    hits: _,
                }
                | CaptureError::IdentifiersInsideCapture
                | CaptureError::SchemaChanged {
                    item: _,
                    at: _,
                    expected: _,
                    found: _,
                } => Err(text.into()),
            }
        }
    }
}

/// A key that is no word of the command language.
pub(super) fn plain(key: &'static str) -> Result<&'static str, Box<dyn Error>> {
    if command_words().contains(key) {
        return Err("the catalog has the plain key".into());
    }
    Ok(key)
}

/// The place of the only hit of the file `name` holding `content`, as it is printed.
pub(super) fn placed(
    name: &str,
    content: &str,
    identifiers: &[Identifier],
) -> Result<String, Box<dyn Error>> {
    let (hits, _) = refusal(name, content, identifiers)?.ok_or("the file passed")?;
    let [hit] = hits.as_slice() else {
        return Err(format!("{} hits, not one", hits.len()).into());
    };
    Ok(hit.place.to_string())
}

/// A short name equal to a firmware key that also stands as a value on the same line: the key
/// is a catalog word and exempt, the value is what refuses.
///
/// # Panics
///
/// Panics when the printed place differs.
#[test]
fn a_firmware_key_beside_a_value_names_the_value() -> TestResult {
    let word = command_word(4..=5)?;
    let content = serde_json::to_string_pretty(&json!({plain("zz")?: {&word: &word}}))?;
    assert_eq!(
        placed(
            "item.json",
            &content,
            &[identifier(&word, IdentifierKind::Host)]
        )?,
        format!("where=key-and-value path=$.<data>.{word} firmware_key=yes exempt_reason=in_value"),
        "the place"
    );
    Ok(())
}

/// A key that is a catalog word is still a refusal when the identifier is not a short generic
/// name: the reason is the identifier's, the key is a firmware key.
///
/// # Panics
///
/// Panics when a printed place differs.
#[test]
fn a_firmware_key_that_is_refused_names_the_strict_reason() -> TestResult {
    let (short, long, mixed) = (
        command_word(4..=5)?,
        command_word(6..=6)?,
        mixed_command_word()?,
    );
    for (word, kind, reason) in [
        (&short, IdentifierKind::Secret, "not_name_kind"),
        (&long, IdentifierKind::Host, "too_long"),
        (&mixed, IdentifierKind::Host, "not_ascii_letters"),
    ] {
        assert_eq!(
            placed("item.json", &keyed(word)?, &[identifier(word, kind)])?,
            format!("where=key path=$.<data>.{word} firmware_key=yes exempt_reason={reason}"),
            "{reason}: the place"
        );
    }
    Ok(())
}

/// A name spelled like no command word as a key is a data key, never shown as itself; a second
/// learned value on its line does not make it a value match, the same name as a value does.
///
/// # Panics
///
/// Panics when a printed place differs.
#[test]
fn a_data_key_is_named_as_data() -> TestResult {
    let data = data_word()?;
    let other = format!("{}{}", "othmrk", "9z");
    let names = [
        identifier(&data, IdentifierKind::Host),
        identifier(&other, IdentifierKind::User),
    ];
    let expected =
        "where=key path=$.<data>.<data> firmware_key=no exempt_reason=not_a_catalog_word";
    assert_eq!(
        placed("item.json", &keyed(&data)?, &names)?,
        expected,
        "alone"
    );
    let beside = serde_json::to_string_pretty(&json!({plain("zz")?: {&data: &other}}))?;
    assert_eq!(
        placed("item.json", &beside, &names)?,
        expected,
        "beside another value"
    );
    let unindented = format!("{{\n\"zz\": {{\n\"{data}\": 1\n}}\n}}");
    assert_eq!(
        placed("item.json", &unindented, &names)?,
        expected,
        "a string that opens its line"
    );
    let twice = serde_json::to_string_pretty(&json!({plain("zz")?: {&data: &data}}))?;
    assert_eq!(
        placed("item.json", &twice, &names)?,
        "where=key-and-value path=$.<data>.<data> firmware_key=no exempt_reason=not_a_catalog_word",
        "as key and value"
    );
    Ok(())
}

/// A match in a value names the value's path: a catalog word as itself, every other key as data,
/// and no key flag.
///
/// # Panics
///
/// Panics when the printed place differs.
#[test]
fn a_value_is_named_by_its_path() -> TestResult {
    let (word, under) = (command_word(4..=5)?, command_word(7..=9)?);
    let content =
        serde_json::to_string_pretty(&json!({plain("zz")?: {&under: {plain("yy")?: &word}}}))?;
    assert_eq!(
        placed(
            "item.json",
            &content,
            &[identifier(&word, IdentifierKind::Host)]
        )?,
        format!("where=value path=$.<data>.{under}.<data> firmware_key=- exempt_reason=in_value"),
        "the place"
    );
    Ok(())
}

/// An array element is named by its index, also after a container that closed before it, and
/// a path of more than twelve steps ends with `...`.
///
/// # Panics
///
/// Panics when a path differs.
#[test]
fn an_index_is_shown_and_a_long_path_is_cut() -> TestResult {
    let data = data_word()?;
    let names = [identifier(&data, IdentifierKind::Host)];
    let listed = serde_json::to_string_pretty(
        &json!({plain("zz")?: ["first", {plain("yy")?: 1_u8}, &data]}),
    )?;
    assert!(
        placed("item.json", &listed, &names)?.contains(" path=$.<data>[2] "),
        "an element"
    );
    for (steps, tail) in [(12_usize, ""), (13, "...")] {
        let mut nested = Value::String(data.clone());
        for _ in 0..steps {
            nested = json!({plain("zz")?: nested});
        }
        let deep = serde_json::to_string_pretty(&nested)?;
        let expected = format!(" path=${}{tail} ", ".<data>".repeat(12));
        assert!(
            placed("item.json", &deep, &names)?.contains(&expected),
            "{steps} steps"
        );
    }
    Ok(())
}
