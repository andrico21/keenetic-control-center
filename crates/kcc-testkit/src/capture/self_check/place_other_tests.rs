//! The place of a hit that is no key or value of a valid JSON file.
//!
//! These are a malformed or text file, a bare literal, the manifest, an address in another
//! spelling and a foreign address.
//!
//! The words of the command language come from the offline catalog at run time and the
//! planted values are built at run time; no message carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::json;
use tempfile::TempDir;

use super::{
    leak_tests::identifier,
    place::{Reason, Within},
    place_tests::{placed, plain, refusal},
    self_check,
    structural_tests::{command_word, data_word, keyed},
};
use crate::{
    anonymize::{IdentifierKind, vocabulary::Vocabulary},
    capture::{CaptureError, Rendered},
};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// A file that is no valid JSON file, a text file and a match outside every JSON string have
/// no key and no path; the reason names the file, the string or the identifier.
///
/// # Panics
///
/// Panics when a printed place differs.
#[test]
fn a_malformed_file_a_text_file_and_a_bare_literal_have_no_path() -> TestResult {
    let word = command_word(4..=5)?;
    let valid = keyed(&word)?;
    let malformed = format!("{{\"zz\": {{\"{word}\": 1,}}}}");
    for (case, name, content, kind, reason) in [
        (
            "trailing comma",
            "item.json",
            &malformed,
            IdentifierKind::Host,
            "file_not_json",
        ),
        (
            "text file",
            "item.txt",
            &valid,
            IdentifierKind::Host,
            "file_not_json",
        ),
        (
            "text file, a secret",
            "item.txt",
            &valid,
            IdentifierKind::Secret,
            "not_name_kind",
        ),
    ] {
        assert_eq!(
            placed(name, content, &[identifier(&word, kind)])?,
            format!("where=text path=- firmware_key=- exempt_reason={reason}"),
            "{case}"
        );
    }
    let literal = serde_json::to_string_pretty(&json!({plain("zz")?: true}))?;
    assert_eq!(
        placed(
            "item.json",
            &literal,
            &[identifier(&true.to_string(), IdentifierKind::Host)]
        )?,
        "where=text path=- firmware_key=- exempt_reason=outside_string",
        "a bare literal"
    );
    Ok(())
}

/// A refusal prints the four parts after the existing ones, for a data key, a value and a
/// key beside a value, and the manifest is its own reason.
///
/// # Panics
///
/// Panics when the text lacks a part or a manifest hit has another place.
#[test]
fn a_refusal_prints_the_place_after_the_existing_parts() -> TestResult {
    let data = data_word()?;
    let names = [identifier(&data, IdentifierKind::Host)];
    let (_, text) = refusal("item.json", &keyed(&data)?, &names)?.ok_or("the file passed")?;
    assert!(
        text.contains(
            "matched-len=4 where=key path=$.<data>.<data> firmware_key=no exempt_reason=not_a_catalog_word"
        ),
        "the text lacks the place"
    );
    let scratch = TempDir::new()?;
    let rendered = Rendered {
        directory: "capture".to_owned(),
        files: [("item.json".to_owned(), "{}".to_owned())].into(),
        manifest: json!({
            "title": &data,
            "items": [{"name": "item", "file": "item.json", &data: 1_u8}]
        }),
        identifiers: names.to_vec(),
        sources: Vec::new(),
        vocabulary: Vocabulary::default(),
    };
    let directory = rendered.write(scratch.path())?;
    let Err(CaptureError::IdentifierLeaked {
        item: _,
        kind: _,
        hits,
    }) = self_check(&directory, &rendered)
    else {
        return Err("the manifest passed".into());
    };
    let found: Vec<(bool, Option<Within>, Reason)> = hits
        .iter()
        .map(|hit| {
            (
                hit.location.starts_with("key of"),
                hit.place.within,
                hit.place.reason,
            )
        })
        .collect();
    assert_eq!(found.len(), 2, "the manifest hits");
    for expected in [
        (true, Some(Within::Key), Reason::InManifest),
        (false, Some(Within::Value), Reason::InManifest),
    ] {
        assert!(found.contains(&expected), "a manifest hit is missing");
    }
    Ok(())
}

/// A learned address written in another spelling, and a foreign address nobody learned, are
/// placed at their string; the reason is that they are no learned name.
///
/// # Panics
///
/// Panics when a printed place differs.
#[test]
fn an_address_is_placed_at_its_string_and_is_never_a_name() -> TestResult {
    let learned = format!("{}.0.113.{}", 203_u8, 7_u8);
    let dashed = learned.replace('.', "-");
    let foreign = format!("{}:{}::{}", "2a00", "1450", 1_u8);
    for (case, text, names, reason) in [
        (
            "a spelling",
            dashed,
            vec![identifier(&learned, IdentifierKind::Address)],
            "not_name_kind",
        ),
        ("a foreign address", foreign, Vec::new(), "not_learned"),
    ] {
        let content = serde_json::to_string_pretty(&json!({plain("zz")?: {plain("yy")?: text}}))?;
        assert_eq!(
            placed("item.json", &content, &names)?,
            format!("where=value path=$.<data>.<data> firmware_key=- exempt_reason={reason}"),
            "{case}"
        );
    }
    Ok(())
}
