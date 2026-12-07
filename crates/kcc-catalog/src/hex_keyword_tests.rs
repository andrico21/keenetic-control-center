//! A keyword argument whose documented value is `Hex` takes hexadecimal digits.
//!
//! The manuals write the KeenDNS transfer code of `ndns book-name` as the keyword `Hex`:
//! the kind of the value, not a word to type.

#![expect(clippy::missing_panics_doc, reason = "a test fails by panicking")]

use core::str::FromStr as _;

use kcc_rci::version::FirmwareVersion;
use secrecy::SecretString;
use serde_json::{Value, json};

use crate::{Catalog, HttpMethod};

/// One firmware of each generated line.
const FIRMWARES: [&str; 3] = ["4.3.9", "5.0.12", "5.1.0"];

/// The KN-1811 view of `title`.
#[expect(clippy::expect_used, reason = "the embedded test catalog is valid")]
fn catalog(title: &str) -> Catalog {
    Catalog::for_firmware_and_model(
        FirmwareVersion::from_str(title).expect("test firmware is valid"),
        Some("KN-1811"),
    )
    .expect("generated catalog is valid")
}

/// Hexadecimal digits of one to 128 characters are a transfer code; the placeholder word,
/// other text, an empty code, an overlong code and a number that is not text are refused.
#[test]
fn a_transfer_code_is_one_to_128_hexadecimal_digits() {
    for title in FIRMWARES {
        let catalog = catalog(title);
        let accepted_text = |value: Value| {
            catalog
                .validate(
                    "ndns book-name",
                    HttpMethod::Post,
                    &json!({"name": "label", "domain": "zone", "transfer-code": value}),
                )
                .is_ok()
        };
        for accepted in [
            json!("0"),
            json!("0123456789abcdefABCDEF"),
            json!("a".repeat(128)),
        ] {
            assert!(accepted_text(accepted.clone()), "{title}: {accepted}");
        }
        for refused in [
            json!(""),
            json!("Hex"),
            json!("xyz"),
            json!("12 34"),
            json!("12\n34"),
            json!("a".repeat(129)),
            json!(1234_i64),
        ] {
            assert!(!accepted_text(refused.clone()), "{title}: {refused}");
        }
    }
}

/// The code is validated as a secret argument too: the request holds the marker, never the
/// digits.
#[test]
fn a_secret_transfer_code_is_validated_and_never_printed() {
    let catalog = catalog("5.1.0");
    let code = format!("{}{}", "ab12".repeat(4), 7_u8);
    let request = catalog
        .validate_secret(
            "ndns book-name",
            "transfer-code",
            SecretString::from(code.clone()),
        )
        .ok();
    assert!(request.is_some(), "a hexadecimal code validates");
    let shown = format!("{request:?}");
    assert!(!shown.contains(&code), "the code is not in Debug: {shown}");
    assert!(
        catalog
            .validate_secret(
                "ndns book-name",
                "transfer-code",
                SecretString::from("nonhex".to_owned())
            )
            .is_err(),
        "text that is not hexadecimal is refused"
    );
}

/// A transfer code that arrives in a plain request body is moved out of it: the validated
/// request holds the marker, never the digits.
#[test]
fn a_transfer_code_in_a_plain_request_is_redacted() {
    let catalog = catalog("5.1.0");
    let code = format!("{}{}", "ab12".repeat(4), 7_u8);
    let request = catalog
        .validate(
            "ndns book-name",
            HttpMethod::Post,
            &json!({"name": "label", "domain": "zone", "transfer-code": code}),
        )
        .ok();
    let shown = format!("{:?}", request.as_ref().map(crate::ValidatedRequest::value));
    assert!(request.is_some(), "a hexadecimal code validates");
    assert!(
        !shown.contains(&code),
        "the code is not in the request: {shown}"
    );
    assert!(shown.contains("<redacted>"), "{shown}");
}
