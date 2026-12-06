//! The anonymizer never writes what the self-check refuses.
//!
//! The anonymizer and the self-check read secret shapes with one rule, so a value the
//! anonymizer wrote must never be a survivor, whatever it was before. Every class of
//! secret the anonymizer replaces goes through the real `Anonymizer` and then the real
//! self-check; a failure names the case, never a value. The generated strings are in
//! `generated_tests`.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::{Value, json};
use tempfile::TempDir;

use super::self_check;
use crate::{
    anonymize::{Anonymizer, Identifier, vocabulary::Vocabulary},
    capture::{CaptureError, Rendered},
};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// A Base64-alphabet token of `length` characters holding a letter and a digit.
pub(super) fn token(length: usize) -> String {
    format!("Zq7{}", "kF/+".repeat(length.div_ceil(4)))
        .chars()
        .take(length)
        .collect()
}

/// A hexadecimal run of `length` characters holding a letter and a digit.
pub(super) fn hex(length: usize) -> String {
    "0a1b2c3d4e5f6789"
        .repeat(length.div_ceil(16))
        .chars()
        .take(length)
        .collect()
}

/// A PEM block around a token body.
pub(super) fn pem() -> String {
    format!(
        "{}{} KEY{}\n{}\n{}{} KEY{}",
        "-----",
        "BEGIN PRIVATE",
        "-----",
        token(64),
        "-----",
        "END PRIVATE",
        "-----"
    )
}

/// Whether the self-check accepts a capture whose data files are `json` (`item.json`) and
/// `text` (`item.txt`) and whose run learned `identifiers`; a refusal is reported without a
/// value.
///
/// # Errors
///
/// Setup I/O errors, or a self-check error other than a leak.
pub(super) fn accepted(
    json: &Value,
    text: &str,
    identifiers: &[Identifier],
) -> Result<bool, Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let rendered = Rendered {
        directory: "capture".to_owned(),
        files: [
            ("item.json".to_owned(), json.to_string()),
            ("item.txt".to_owned(), text.to_owned()),
        ]
        .into(),
        manifest: json!({"items": []}),
        identifiers: identifiers.to_vec(),
        sources: Vec::new(),
        vocabulary: Vocabulary::default(),
    };
    let directory = rendered.write(scratch.path())?;
    match self_check(&directory, &rendered) {
        Ok(()) => Ok(true),
        Err(CaptureError::IdentifierLeaked {
            item: _,
            kind: _,
            hits: _,
        }) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// What the anonymizer writes for `input` as a member value, as an object key and as a line
/// of text, and whether the self-check accepts all three.
fn survives_nothing(anonymizer: &mut Anonymizer, input: &str) -> Result<bool, Box<dyn Error>> {
    let member = anonymizer.json(&json!({"note": input}))?;
    let keyed = anonymizer.json(&json!({ input: 1_u8 }))?;
    let line = anonymizer.text(&format!("log: {input} end"))?;
    accepted(&json!([member, keyed]), &line, &[])
}

/// Every secret class the anonymizer replaces, each in the forms a router answers with, is
/// accepted by the self-check once replaced.
///
/// # Panics
///
/// Panics when the anonymizer writes what the self-check refuses.
#[test]
fn what_the_anonymizer_writes_for_every_secret_class_passes_the_self_check() -> TestResult {
    let query = |pairs: &str| format!("{}://dyn.example/nic?{pairs}", "https");
    let mut cases: Vec<(&str, String)> = vec![
        ("pem", pem()),
        ("pem without end", pem().replace("END", "")),
        ("userinfo", format!("{}://user:pw-1@dyn.example/x", "https")),
        ("userinfo only", format!("{}://user-1@dyn.example/x", "ssh")),
        (
            "userinfo, query",
            format!("{}://u:p@dyn.example/x?token=abc", "https"),
        ),
        ("query credential", query("token=planted-1&x=1")),
        ("query credentials", query("key=a&pass=b&pwd=c&secret=d")),
        ("query, last", query("x=1&password=planted-1")),
        ("query, fragment", query("password=planted-1#frag")),
        ("query, empty", query("password=&x=1")),
        (
            "query, placeholders",
            query("password={password}&x=${x}&key=$key"),
        ),
        (
            "query, mixed",
            query("user={u}&password=planted-1&host={h}"),
        ),
        ("base64 of 32", token(32)),
        ("base64 of 33", token(33)),
        ("base64 of 60", token(60)),
        ("base64 padded", format!("{}==", token(30))),
        ("hex of 32", hex(32)),
        ("hex of 64", hex(64)),
        ("after a name", format!("name={}", token(40))),
        (
            "in a url path",
            format!("{}://dyn.example/{}", "https", token(40)),
        ),
        ("ns3", format!("ns3 {}", token(40))),
        ("quoted ns3", format!("ns3 \"{}\"", token(40))),
        ("wireguard key", format!("{}=", token(43))),
        ("a marker", "<redacted>".to_owned()),
        (
            "markers in a url",
            format!("{}://<redacted>@h/x?token=<redacted>&a=<redacted>", "https"),
        ),
    ];
    cases.extend([
        ("31 characters", token(31)),
        ("a template url", query("hostname={hostname}&myip=${ip}")),
    ]);
    let mut anonymizer = Anonymizer::new();
    for (case, input) in cases {
        assert!(
            survives_nothing(&mut anonymizer, &input)?,
            "{case}: the anonymizer wrote what the self-check refuses"
        );
    }
    Ok(())
}
