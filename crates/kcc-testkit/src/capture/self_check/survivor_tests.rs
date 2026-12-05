//! The self-check finds a credential, an identity or a secret shape nobody learned.
//!
//! Planted values are built at run time; no assertion message carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::{Value, json};
use tempfile::TempDir;

use super::{hits::LeakHit, self_check};
use crate::{
    anonymize::{IdentifierKind, vocabulary::Vocabulary},
    capture::{CaptureError, Rendered},
};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// What a refused self-check reports: the file, the kind and every hit.
type Refusal = (String, IdentifierKind, Vec<LeakHit>);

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

/// Self-checks a capture whose data files are `files` (name and content), written with
/// `vocabulary` as the firmware's words: the refusal, or `None` when it passes.
///
/// # Errors
///
/// Setup I/O errors, or a self-check error other than a leak.
fn check(
    files: &[(&str, &str)],
    vocabulary: Vocabulary,
) -> Result<Option<Refusal>, Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let rendered = Rendered {
        directory: "capture".to_owned(),
        files: files
            .iter()
            .map(|(name, content)| ((*name).to_owned(), (*content).to_owned()))
            .collect(),
        manifest: json!({"items": []}),
        identifiers: Vec::new(),
        sources: Vec::new(),
        vocabulary,
    };
    let directory = rendered.write(scratch.path())?;
    match self_check(&directory, &rendered) {
        Ok(()) if directory.exists() => Ok(None),
        Ok(()) => Err("a passing self-check removed the directory".into()),
        Err(CaptureError::IdentifierLeaked { item, kind, hits }) if !directory.exists() => {
            Ok(Some((item, kind, hits)))
        }
        Err(error) => Err(error.into()),
    }
}

/// The kind a refused JSON document reports, `None` when it passes.
fn kind_of(document: &Value) -> Result<Option<IdentifierKind>, Box<dyn Error>> {
    let text = document.to_string();
    Ok(check(&[("item.json", &text)], Vocabulary::default())?.map(|(_, kind, _)| kind))
}

/// A credential member that holds anything but the marker, at any depth and in any
/// spelling, is a survivor; the marker, a zero and a boolean are not.
///
/// # Panics
///
/// Panics when a credential passes or an ordinary value fails.
#[test]
fn a_credential_member_that_was_not_replaced_is_a_survivor() -> TestResult {
    for name in [
        "pin",
        "pwd",
        "pass",
        "apikey",
        "api-key",
        "auth-token",
        "access-key",
        "password",
        "Client_Secret",
    ] {
        let found = kind_of(&json!({"outer": {name: format!("planted-{}", name.len())}}))?;
        assert_eq!(found, Some(IdentifierKind::Secret), "{name} passed");
    }
    assert_eq!(
        kind_of(&json!({"api-key": {"inner": ["planted-text"]}}))?,
        Some(IdentifierKind::Secret),
        "inside a credential object"
    );
    assert_eq!(
        kind_of(&json!({"pin": 4821_u32}))?,
        Some(IdentifierKind::Secret),
        "a number that was not zeroed"
    );
    for (case, document) in [
        ("the marker", json!({"pin": "<redacted>", "password": ""})),
        ("a zero", json!({"pin": 0_u8})),
        ("a boolean", json!({"auth-token": true, "pin": null})),
        (
            "a near miss",
            json!({"key-id": "plain-1", "rekey": {"delay": 9_u8}}),
        ),
    ] {
        assert_eq!(kind_of(&document)?, None, "{case} failed");
    }
    Ok(())
}

/// An identity member that holds a name that is neither an alias, nor a firmware word, nor
/// empty is a survivor.
///
/// # Panics
///
/// Panics when a name passes or an alias fails.
#[test]
fn an_identity_member_that_was_not_replaced_is_a_survivor() -> TestResult {
    for name in ["login", "username", "identity", "email", "number"] {
        let found = kind_of(&json!([{ name: "planted-person-5" }]))?;
        assert_eq!(found, Some(IdentifierKind::User), "{name} passed");
    }
    for (case, document) in [
        ("an alias", json!({"login": "user-3", "number": "user-4"})),
        ("empty", json!({"identity": ""})),
        ("a number", json!({"number": 7_u8})),
        ("a boolean", json!({"multi-login": true})),
    ] {
        assert_eq!(kind_of(&document)?, None, "{case} failed");
    }
    let text = json!({"login": "admin"}).to_string();
    let words = Vocabulary::new(["admin"]);
    assert_eq!(
        check(&[("item.json", &text)], words)?.map(|found| found.1),
        None,
        "a firmware word"
    );
    Ok(())
}

/// A PEM block, URL userinfo, a credential query value or a token in a value or a key of a
/// data file is a survivor; so is each in a text file.
///
/// # Panics
///
/// Panics when a shape passes.
#[test]
fn a_secret_shape_that_the_rules_would_replace_is_a_survivor() -> TestResult {
    let pem = format!(
        "{}{} KEY{}\n{}",
        "-----",
        "BEGIN PRIVATE",
        "-----",
        token(40)
    );
    let url = format!("{}://user:{}@host.example/x", "https", "k".repeat(8));
    let query = format!("{}://host.example/x?token=planted-1", "https");
    for (case, value) in [
        ("a PEM block", pem),
        ("URL userinfo", url),
        ("a query credential", query),
        ("base64 of 32", token(32)),
        ("base64 of 60", token(60)),
        ("hex of 32", hex(32)),
        ("hex of 64", hex(64)),
    ] {
        assert_eq!(
            kind_of(&json!({"blob": value}))?,
            Some(IdentifierKind::Secret),
            "{case} as a value passed"
        );
        assert_eq!(
            kind_of(&json!({ value.clone(): 1_u8 }))?,
            Some(IdentifierKind::Secret),
            "{case} as a key passed"
        );
        let text = format!("line one\nlog: {value} end\n");
        let refused = check(&[("show-log.txt", &text)], Vocabulary::default())?;
        assert_eq!(
            refused.map(|(file, kind, _)| (file, kind)),
            Some(("show-log.txt".to_owned(), IdentifierKind::Secret)),
            "{case} in a text file passed"
        );
    }
    for (case, value) in [
        ("31 characters", token(31)),
        ("an interface", "WifiMaster0/AccessPoint0".to_owned()),
        (
            "a url without userinfo",
            format!("{}://host.example/x?a=1", "https"),
        ),
        (
            "a marker url",
            format!("{}://<redacted>@host.example", "https"),
        ),
    ] {
        assert_eq!(kind_of(&json!({"blob": value}))?, None, "{case} failed");
    }
    Ok(())
}

/// The router's `index` and `checksum` ids and the saved configuration's checksum header are
/// no survivors; the same text anywhere else is.
///
/// # Panics
///
/// Panics when an id fails or the same text passes elsewhere.
#[test]
fn published_ids_and_the_checksum_header_are_not_survivors() -> TestResult {
    let id = hex(32);
    assert_eq!(
        kind_of(&json!({"rows": [{"index": id}], "checksum": id}))?,
        None,
        "published ids"
    );
    assert_eq!(
        kind_of(&json!({"id": id}))?,
        Some(IdentifierKind::Secret),
        "the same text under another member"
    );
    let header = format!("! $$$ Md5 checksum: {id}\ninterface Bridge0\n");
    assert_eq!(
        check(&[("startup-config.txt", &header)], Vocabulary::default())?.map(|found| found.1),
        None,
        "the checksum header"
    );
    let elsewhere = format!("interface Bridge0\n description {id}\n");
    assert!(
        check(&[("startup-config.txt", &elsewhere)], Vocabulary::default())?.is_some(),
        "the same text on another line"
    );
    Ok(())
}

/// A hit names the place, the rule and the length of the value, never the value.
///
/// # Panics
///
/// Panics when a hit shows a value or misplaces it.
#[test]
fn a_hit_names_the_place_and_never_the_value() -> TestResult {
    let pin = "planted-pin-5071";
    let document = json!({"nvox": {"dect": {"base": {"pin": pin}}}, "Planted-Key-9": {"login": "planted-person-5"}});
    let text = document.to_string();
    let Some((item, kind, hits)) = check(&[("item.json", &text)], Vocabulary::default())? else {
        return Err("a survivor passed".into());
    };
    assert_eq!(item, "item.json");
    assert!(
        [IdentifierKind::Secret, IdentifierKind::User].contains(&kind),
        "the kind of the first hit"
    );
    let places: Vec<&str> = hits.iter().map(|hit| hit.location.as_str()).collect();
    assert!(places.contains(&"$.nvox.dect.base.pin"), "{places:?}");
    assert!(places.contains(&"$.*.login"), "{places:?}");
    for hit in &hits {
        let shown = hit.to_string();
        assert!(
            !shown.contains(pin) && !shown.contains("planted-person"),
            "a hit shows a value"
        );
        assert!(shown.contains("unlearned ("), "the rule is named: {shown}");
    }
    Ok(())
}

/// The entries of a name-keyed map are names, not members: a name that reads like a
/// credential or an identity is no survivor.
///
/// # Panics
///
/// Panics when a name is judged as a member.
#[test]
fn an_entry_of_a_name_keyed_map_is_a_name() -> TestResult {
    for document in [
        json!({"user": {"login": "planted-note-4", "pin": "planted-note-5"}}),
        json!({"known": {"host": {"identity": "planted-note-6"}}}),
    ] {
        assert_eq!(kind_of(&document)?, None, "a name was judged as a member");
    }
    Ok(())
}
