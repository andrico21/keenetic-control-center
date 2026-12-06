//! The anonymizer never writes what the self-check refuses.
//!
//! The anonymizer and the self-check read secret shapes with one rule, so a value the
//! anonymizer wrote must never be a survivor, whatever it was before. Every class of
//! secret the anonymizer replaces, and many generated strings built from the pieces of URLs,
//! templates, keys and markers, go through the real `Anonymizer` and then the real
//! self-check; a failure names the case and its recipe, never a value.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::{error::Error, iter};

use serde_json::{Value, json};
use tempfile::TempDir;

use super::self_check;
use crate::{
    anonymize::{Anonymizer, vocabulary::Vocabulary},
    capture::{CaptureError, Rendered},
};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// A Base64-alphabet token of `length` characters holding a letter and a digit.
fn token(length: usize) -> String {
    format!("Zq7{}", "kF/+".repeat(length.div_ceil(4)))
        .chars()
        .take(length)
        .collect()
}

/// A hexadecimal run of `length` characters holding a letter and a digit.
fn hex(length: usize) -> String {
    "0a1b2c3d4e5f6789"
        .repeat(length.div_ceil(16))
        .chars()
        .take(length)
        .collect()
}

/// A PEM block around a token body.
fn pem() -> String {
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
/// `text` (`item.txt`); a refusal is reported without a value.
///
/// # Errors
///
/// Setup I/O errors, or a self-check error other than a leak.
fn accepted(json: &Value, text: &str) -> Result<bool, Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let rendered = Rendered {
        directory: "capture".to_owned(),
        files: [
            ("item.json".to_owned(), json.to_string()),
            ("item.txt".to_owned(), text.to_owned()),
        ]
        .into(),
        manifest: json!({"items": []}),
        identifiers: Vec::new(),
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
    accepted(&json!([member, keyed]), &line)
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

/// The next value of a fixed-seed generator (`SplitMix64`), so a failing case reproduces.
fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let first = (*state ^ (*state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let second = (first ^ (first >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    second ^ (second >> 31)
}

/// The pieces a generated string is made of: URL parts, query parameters with credential
/// and ordinary names, placeholders, markers, quoting characters and the secret shapes.
fn pieces() -> Vec<String> {
    let mut found: Vec<String> = [
        "https://",
        "http://",
        "://",
        "ftp://",
        "ssh://",
        "@",
        ":",
        "/",
        "?",
        "&",
        "#",
        "=",
        "==",
        " ",
        "\n",
        "\"",
        "'",
        "<",
        ">",
        "`",
        "\\",
        "%41",
        "%",
        "-----",
        "-----BEGIN KEY-----",
        "-----END KEY-----",
        "ns3 ",
        "<redacted>",
        "user",
        "user:pw",
        "dyn.example",
        "[::1]",
        "192.0.2.7",
        "02:00:00:00:00:01",
        "{",
        "}",
        "$",
        "${",
        "{}",
        "{x}",
        "${x}",
        "$x",
        "{{x}}",
        "{a b}",
        "$$",
        "{x}y",
        "password",
        "pass",
        "pwd",
        "key",
        "token",
        "secret",
        "apikey",
        "api_key",
        "username",
        "hostname",
        "myip",
        "offline",
        "a",
        "bc",
        "1",
        "9",
        "-",
        "_",
        ".",
        "password=",
        "token=",
        "key={k}",
        "pass=${p}",
        "pwd=$p",
        "token=<redacted>",
    ]
    .map(str::to_owned)
    .to_vec();
    found.extend([
        token(32),
        token(40),
        hex(32),
        format!("{}=", token(43)),
        token(31),
        pem(),
    ]);
    found
}

/// Generated strings made of those pieces, as a member value, an object key and a text
/// line, are accepted by the self-check once anonymized.
///
/// # Panics
///
/// Panics when the anonymizer writes what the self-check refuses.
#[test]
fn generated_strings_never_come_out_as_survivors() -> TestResult {
    let pieces = pieces();
    let count = u64::try_from(pieces.len())?;
    let mut state = 0x6b63_635f_6361_7035_u64;
    let mut anonymizer = Anonymizer::new();
    for case in 0_u32..2500 {
        let length = 1_u64.saturating_add(next(&mut state).rem_euclid(24));
        let recipe: Vec<usize> = iter::repeat_with(|| {
            usize::try_from(next(&mut state).rem_euclid(count)).unwrap_or_default()
        })
        .take(usize::try_from(length)?)
        .collect();
        let input: String = recipe
            .iter()
            .filter_map(|index| pieces.get(*index).map(String::as_str))
            .collect();
        assert!(
            survives_nothing(&mut anonymizer, &input)?,
            "case {case}, pieces {recipe:?}: the anonymizer wrote what the self-check refuses"
        );
    }
    Ok(())
}
