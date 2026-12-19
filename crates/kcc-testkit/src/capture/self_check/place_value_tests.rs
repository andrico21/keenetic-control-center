//! The place of a hit carries no value, and the diagnostics never change what is refused.
//!
//! Every planted marker is built at run time; no message carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::json;

use super::{
    hits::MAX_HITS_PER_FILE,
    leak_tests::identifier,
    place_tests::{plain, refusal},
    structural_tests::{command_word, data_word, keyed},
    structure,
};
use crate::{
    anonymize::{Identifier, IdentifierKind},
    capture::detector::Detector,
};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// The places a self-check refuses `content` of the file `name` at, as the decision rule alone
/// finds them: the lines that leak once the keys of the firmware are blanked, or `None` when the
/// file passes.
fn decided(name: &str, content: &str, identifiers: &[Identifier]) -> Option<Vec<String>> {
    let data = structure::data_of(name, content);
    let detector = Detector::new(identifiers);
    let _: (IdentifierKind, Option<usize>) = detector.finding_in(content, &data)?;
    Some(
        content
            .lines()
            .zip(data.lines())
            .enumerate()
            .filter(|(_, (line, blanked))| detector.finding_in(line, blanked).is_some())
            .map(|(index, _)| format!("line {}", index.saturating_add(1)))
            .take(MAX_HITS_PER_FILE)
            .collect(),
    )
}

/// A refusal shows neither a learned name, nor a key, nor a string value of the file: not
/// in a hit, not in its path and not anywhere in the text `kcc-capture` prints.
///
/// # Panics
///
/// Panics when a marker appears or no place was printed.
#[test]
fn a_refusal_carries_no_name_key_or_value() -> TestResult {
    let name = data_word()?;
    let long = format!("{}{}", "lngmrk", "zq");
    let data_key = format!("{}{}", "dkmrk", "7q");
    let value = format!("{}-{}", "valmrk", "8821");
    let outer = format!("{}{}", "outmrk", "w3");
    let tree = json!({
        &outer: {
            &data_key: {&name: &value, plain("note")?: format!("see {name} here")},
            &long: {&long: 1_u8}
        }
    });
    let names = [
        identifier(&name, IdentifierKind::Host),
        identifier(&long, IdentifierKind::User),
    ];
    let json_text = serde_json::to_string_pretty(&tree)?;
    for (file, content) in [("item.json", json_text.clone()), ("item.txt", json_text)] {
        let (hits, text) = refusal(file, &content, &names)?.ok_or("the file passed")?;
        assert!(hits.len() >= 4, "{file}: too few hits to mean anything");
        assert!(
            hits.iter().all(|hit| hit.place.within.is_some()),
            "{file}: a hit has no place"
        );
        let lower = text.to_lowercase();
        for marker in [&name, &long, &data_key, &value, &outer] {
            assert!(
                !lower.contains(&marker.to_lowercase()),
                "{file}: the refusal shows a marker of {} characters",
                marker.len()
            );
        }
    }
    Ok(())
}

/// The refusal of a file lists exactly the lines the decision rule refuses.
///
/// It passes exactly what the rule passes, for a firmware key, a data key, a value, a long
/// name, a secret, a key beside a value, a text file and a malformed file.
///
/// # Panics
///
/// Panics when a case's lines differ from the rule's.
#[test]
fn the_diagnostics_list_exactly_what_the_rule_refuses() -> TestResult {
    let (word, data, long) = (command_word(4..=5)?, data_word()?, command_word(6..=6)?);
    let host = |name: &str| vec![identifier(name, IdentifierKind::Host)];
    let beside = serde_json::to_string_pretty(&json!({plain("zz")?: {&word: &word}}))?;
    let value = serde_json::to_string_pretty(&json!({plain("zz")?: {plain("yy")?: &word}}))?;
    let tree = json!({plain("zz")?: {&word: {&data: 1_u8}}});
    let lines = serde_json::to_string_pretty(&tree)?;
    let compact = tree.to_string();
    let malformed = format!("{{\"zz\": {{\"{word}\": 1,}}}}");
    for (case, file, content, names) in [
        ("firmware key", "item.json", keyed(&word)?, host(&word)),
        ("data key", "item.json", keyed(&data)?, host(&data)),
        ("value", "item.json", value, host(&word)),
        ("long name", "item.json", keyed(&long)?, host(&long)),
        (
            "secret",
            "item.json",
            keyed(&word)?,
            vec![identifier(&word, IdentifierKind::Secret)],
        ),
        ("key beside value", "item.json", beside, host(&word)),
        (
            "firmware key line",
            "item.json",
            lines,
            [host(&word), host(&data)].concat(),
        ),
        ("compact line", "item.json", compact, host(&data)),
        ("text file", "item.txt", keyed(&word)?, host(&word)),
        ("malformed file", "item.json", malformed, host(&word)),
    ] {
        let listed = refusal(file, &content, &names)?.map(|(hits, _)| {
            hits.into_iter()
                .map(|hit| hit.location)
                .collect::<Vec<String>>()
        });
        assert_eq!(listed, decided(file, &content, &names), "{case}: the lines");
    }
    Ok(())
}
