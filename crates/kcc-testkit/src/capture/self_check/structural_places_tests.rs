//! Where the check reads a short generic name that is spelled like a key of the command
//! language: a hit's line, the kinds of file, the manifest and a whole capture.
//!
//! The key words come from the offline command catalog at run time and the data words are
//! built at run time; no message carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::{Value, json};
use tempfile::TempDir;

use super::{
    collision_tests::{capture, checked, places, refused},
    hits::LeakHit,
    leak_tests::identifier,
    pipeline_tests::answered,
    self_check,
    structural_tests::{command_word, data_word, keyed},
};
use crate::{
    anonymize::{Identifier, IdentifierKind, vocabulary::Vocabulary},
    capture::{CaptureError, Captured, Rendered, Request, fidelity::keyed::command_words},
};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// Short words of the command language that a user, host, proxy or schedule can be called.
const SHORT_COMMAND_WORDS: [&str; 4] = ["ssid", "type", "name", "cloud"];

/// The hits of the self-check of `content` written as the file `name`.
fn hits_of(
    name: &str,
    content: &str,
    identifiers: &[Identifier],
) -> Result<Vec<LeakHit>, Box<dyn Error>> {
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
        Err(CaptureError::IdentifierLeaked {
            item,
            kind: _,
            hits,
        }) if item == name => Ok(hits),
        Err(error) => Err(error.into()),
        Ok(()) => Err("the self-check passed".into()),
    }
}

/// The capture of a router whose interface description is `word` and whose `show` answer is
/// `answer`.
fn described(word: &str, answer: Value) -> Vec<Captured> {
    vec![
        answered(
            "show-interface",
            Request::Show("show/interface"),
            json!({"Bridge0": {"description": word}}),
        ),
        answered("show-zz-one", Request::Show("show/zz/one"), answer),
    ]
}

/// A refusal lists the places the check refuses, not the firmware keys it accepts, and
/// points at the data key's line.
///
/// # Panics
///
/// Panics when the hits differ.
#[test]
fn a_refusal_lists_only_the_data_key() -> TestResult {
    let (word, data) = (command_word(4..=5)?, data_word()?);
    let content = serde_json::to_string_pretty(&json!({"zz": {&word: {&data: 1_u8}}}))?;
    let identifiers = [
        identifier(&word, IdentifierKind::Host),
        identifier(&data, IdentifierKind::Host),
    ];
    let hits = hits_of("item.json", &content, &identifiers)?;
    let found: Vec<(&str, Option<usize>, &str)> = hits
        .iter()
        .map(|hit| (hit.location.as_str(), hit.length, hit.class.as_str()))
        .collect();
    assert_eq!(
        found,
        [("line 4", Some(4), "len4/ascii-letters")],
        "the hits of the file"
    );
    Ok(())
}

/// Through the whole pipeline: an interface description that is spelled like a key of the
/// command language is replaced where it is a value, the key stays and the capture is
/// delivered.
///
/// # Panics
///
/// Panics when the capture is refused, the value is written or the key changes.
#[test]
fn a_description_equal_to_a_firmware_key_is_replaced_as_a_value_and_kept_as_a_key() -> TestResult {
    let word = command_word(4..=5)?;
    let answer =
        json!({"zz": {word.clone(): {"enable": true}, "note": format!("see {word} here")}});
    let (outcome, delivered) = checked(&described(&word, answer))?;
    let rendered = outcome?;
    assert!(delivered, "the directory was deleted");
    let written: Value = serde_json::from_str(
        rendered
            .files
            .get("show-zz-one.json")
            .ok_or("the answer was not written")?,
    )?;
    assert!(
        written.pointer(&format!("/zz/{word}/enable")).is_some(),
        "the key was renamed"
    );
    let note = written
        .pointer("/zz/note")
        .and_then(Value::as_str)
        .ok_or("the note was not written")?;
    assert!(
        !note.to_lowercase().contains(&word),
        "the value kept the name"
    );
    let interface = rendered
        .files
        .get("show-interface.json")
        .ok_or("the interfaces were not written")?;
    assert!(
        !interface.to_lowercase().contains(&word),
        "the description kept the name"
    );
    Ok(())
}

/// Through the whole pipeline: a description that is the key of a map nobody defines is
/// still refused, and its directory deleted.
///
/// # Panics
///
/// Panics when the capture is delivered or refused another way.
#[test]
fn a_description_equal_to_a_data_key_still_refuses_the_capture() -> TestResult {
    let data = data_word()?;
    let answer = json!({"zz": {data.clone(): {"enable": true}, "other": {"enable": false}}});
    assert!(
        refused(&checked(&described(&data, answer))?),
        "the capture was delivered or refused another way"
    );
    Ok(())
}

/// A user, host, proxy or schedule called like a short command word is delivered.
///
/// The firmware key stays where an answer has it, in every place, and the configuration's map
/// entry is the alias.
///
/// # Panics
///
/// Panics when such a capture is refused, the key is renamed or the name is written.
#[test]
fn a_registered_short_name_spelled_like_a_command_word_keeps_the_key() -> TestResult {
    for word in SHORT_COMMAND_WORDS {
        assert!(command_words().contains(word), "{word} is no command word");
        for kind in 0_usize..4 {
            for (place, answer) in places(word).into_iter().enumerate() {
                let (outcome, delivered) = checked(&capture(kind, word, answer))?;
                let rendered = outcome?;
                assert!(delivered, "{word}, kind {kind}, place {place}: deleted");
                let answered = rendered
                    .files
                    .get("show-zz-one.json")
                    .ok_or("the answer was not written")?;
                let configuration = rendered
                    .files
                    .get("rci-root.json")
                    .ok_or("the configuration was not written")?;
                assert!(
                    answered.contains(&format!("\"{word}\":")),
                    "{word}, kind {kind}, place {place}: the key was renamed"
                );
                assert!(
                    !configuration.contains(&format!("\"{word}\"")),
                    "{word}, kind {kind}, place {place}: the name was written"
                );
            }
        }
    }
    Ok(())
}

/// The line of a hit is isolated by the same rule: on one line, the data key is the match, not
/// the firmware key after it.
///
/// # Panics
///
/// Panics when the matched length is the firmware key's.
#[test]
fn a_refusal_isolates_the_data_key_beside_a_firmware_key_on_one_line() -> TestResult {
    let (word, data) = (command_word(5..=5)?, data_word()?);
    let content = format!("{{\"zz\":{{\"{data}\":1,\"{word}\":2}}}}");
    let identifiers = [
        identifier(&word, IdentifierKind::Host),
        identifier(&data, IdentifierKind::Host),
    ];
    let hits = hits_of("item.json", &content, &identifiers)?;
    let found: Vec<(&str, Option<usize>)> = hits
        .iter()
        .map(|hit| (hit.location.as_str(), hit.length))
        .collect();
    assert_eq!(
        found,
        [("line 1", Some(data.len()))],
        "the hits of the file"
    );
    Ok(())
}

/// A file that is not a JSON file is read as written, even when its text is valid JSON.
///
/// # Panics
///
/// Panics when a firmware key passes in a text file.
#[test]
fn a_text_file_is_read_as_written() -> TestResult {
    let word = command_word(4..=5)?;
    let hits = hits_of(
        "item.txt",
        &keyed(&word)?,
        &[identifier(&word, IdentifierKind::Host)],
    )?;
    assert_eq!(hits.len(), 1, "the key of a text file was skipped");
    Ok(())
}

/// The manifest is read as written: a key there is the router's word, never the firmware's.
///
/// # Panics
///
/// Panics when a key of the manifest passes.
#[test]
fn a_key_of_the_manifest_is_never_skipped() -> TestResult {
    let word = command_word(4..=5)?;
    let scratch = TempDir::new()?;
    let rendered = Rendered {
        directory: "capture".to_owned(),
        files: [("item.json".to_owned(), "{}".to_owned())].into(),
        manifest: json!({"items": [{"name": "item", "file": "item.json", &word: 1_u8}]}),
        identifiers: vec![identifier(&word, IdentifierKind::Host)],
        sources: Vec::new(),
        vocabulary: Vocabulary::default(),
    };
    let directory = rendered.write(scratch.path())?;
    assert!(
        matches!(
            self_check(&directory, &rendered),
            Err(CaptureError::IdentifierLeaked { item, kind: _, hits: _ }) if item == "manifest.json"
        ),
        "the manifest key passed"
    );
    Ok(())
}
