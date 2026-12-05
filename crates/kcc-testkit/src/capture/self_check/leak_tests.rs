//! Matching rules of the self-check. Foreign MACs are assembled at run time so this
//! file passes the repository secret scanner; messages never carry a planted value.

use core::error::Error;

use serde_json::json;
use tempfile::TempDir;

use super::self_check;
use crate::{
    anonymize::{Identifier, IdentifierKind, vocabulary::Vocabulary},
    capture::{CaptureError, Rendered},
};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// An identifier of `kind`.
pub(super) fn identifier(value: &str, kind: IdentifierKind) -> Identifier {
    Identifier {
        value: value.to_owned(),
        kind,
    }
}

/// Writes `content` as the only file of a fresh capture directory and self-checks it:
/// `Some(kind)` on a leak (the directory is gone), `None` when it passes (it stays).
///
/// # Errors
///
/// Setup I/O errors, or a self-check error other than a leak.
pub(super) fn leak_in(
    content: &str,
    identifiers: &[Identifier],
) -> Result<Option<IdentifierKind>, Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let rendered = Rendered {
        directory: "capture".to_owned(),
        files: [("item.json".to_owned(), content.to_owned())].into(),
        manifest: json!({"items": [{"name": "item", "file": "item.json"}]}),
        identifiers: identifiers.to_vec(),
        sources: Vec::new(),
        vocabulary: Vocabulary::default(),
    };
    let directory = rendered.write(scratch.path())?;
    match self_check(&directory, &rendered) {
        Ok(()) if directory.exists() => Ok(None),
        Ok(()) => Err("a passing self-check removed the directory".into()),
        Err(CaptureError::IdentifierLeaked {
            item,
            kind,
            hits: _,
        }) if item == "item.json" && !directory.exists() => Ok(Some(kind)),
        Err(error) => Err(error.into()),
    }
}

/// Case variants, values glued to word characters and non-ASCII values are found; a
/// short value only as a whole word (todo 4).
///
/// # Errors
///
/// Setup I/O errors.
///
/// # Panics
///
/// Panics when a variant passes or an ordinary word fails.
#[test]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
fn case_variants_glued_and_non_ascii_values_are_found() -> TestResult {
    let identifiers = [
        identifier("PLANTED-HOST-7", IdentifierKind::Host),
        identifier(
            "\u{414}\u{43e}\u{43c}\u{430}\u{448}\u{43d}\u{438}\u{439}",
            IdentifierKind::Host,
        ),
        identifier("Mama", IdentifierKind::Ssid),
    ];
    let leaking = [
        ("glued underscore", "lease planted-host-7_laptop"),
        ("glued letter", "xplanted-host-7"),
        ("glued hyphen", "Planted-Host-7-pc"),
        (
            "uppercase Cyrillic",
            "\u{43a}\u{43b}\u{438}\u{435}\u{43d}\u{442} \u{414}\u{41e}\u{41c}\u{410}\u{428}\u{41d}\u{418}\u{419}",
        ),
        (
            "Cyrillic glued",
            "\u{434}\u{43e}\u{43c}\u{430}\u{448}\u{43d}\u{438}\u{439}\u{43f}\u{43a}",
        ),
        ("short word", "joined MAMA."),
    ];
    for (case, content) in leaking {
        assert!(leak_in(content, &identifiers)?.is_some(), "{case} passed");
    }
    for (case, content) in [
        ("short inside a word", "mamaliga"),
        ("short glued", "host-mama"),
    ] {
        assert_eq!(leak_in(content, &identifiers)?, None, "{case} failed");
    }
    Ok(())
}

/// A learned MAC is found in colon, hyphen, dotted and bare spelling, any case (todo 4).
///
/// # Errors
///
/// Setup I/O errors.
///
/// # Panics
///
/// Panics when a spelling passes.
#[test]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
fn learned_macs_are_found_in_every_spelling() -> TestResult {
    let mac = [identifier(
        &format!("a4:b1:c2:{}:e4:f5", "d3"),
        IdentifierKind::Mac,
    )];
    for (case, content) in [
        ("colon", format!("A4:B1:C2:{}:E4:F5", "D3")),
        ("hyphen", format!("a4-b1-c2-{}-e4-f5", "d3")),
        ("dotted", format!("mac a4b1.C2D3.{}", "e4f5")),
        ("bare", format!("mac=A4B1C2D3{}", "E4F5")),
    ] {
        assert_eq!(
            leak_in(&content, &mac)?,
            Some(IdentifierKind::Mac),
            "{case} spelling passed"
        );
    }
    Ok(())
}

/// A learned name written percent-encoded is found (todo 4).
///
/// # Errors
///
/// Setup I/O errors.
///
/// # Panics
///
/// Panics when an encoded name passes.
#[test]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
fn percent_encoded_names_are_found() -> TestResult {
    let name = [identifier("Planted Phone", IdentifierKind::Host)];
    for (case, content) in [
        ("space", "GET /x?n=Planted%20Phone&y=1"),
        ("plus", "n=planted+phone"),
        ("every byte", "%50%6c%61%6E%74%65%64%20%50%68%6f%6e%65"),
    ] {
        assert_eq!(
            leak_in(content, &name)?,
            Some(IdentifierKind::Host),
            "{case} encoding passed"
        );
    }
    let cyrillic = [identifier(
        "\u{414}\u{43e}\u{43c}\u{430}\u{448}\u{43d}\u{438}\u{439}",
        IdentifierKind::Host,
    )];
    assert_eq!(
        leak_in(
            "n=%D0%94%D0%BE%D0%BC%D0%B0%D1%88%D0%BD%D0%B8%D0%B9",
            &cyrillic
        )?,
        Some(IdentifierKind::Host),
        "encoded UTF-8 passed"
    );
    Ok(())
}
