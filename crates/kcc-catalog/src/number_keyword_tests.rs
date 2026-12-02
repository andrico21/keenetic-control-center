//! A keyword argument whose documented values include `number` also takes a whole number.
//!
//! The manuals list the Wi-Fi `channel` as the keywords `auto` and `number`; `number` is
//! the kind of the other value, not a word to type.

#![expect(clippy::missing_panics_doc, reason = "a test fails by panicking")]

use core::str::FromStr as _;

use kcc_rci::version::FirmwareVersion;
use serde_json::{Value, json};

use crate::{Catalog, HttpMethod, ValidationIssue};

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

/// Todo 34: a channel is `auto` or a whole number from 1, in text or as a number.
///
/// Zero, a negative or fractional number, a number with a sign or a leading zero, other
/// text and the placeholder word itself are refused; so is the placeholder as a keyword
/// of the `{"keyword": true}` form.
#[test]
fn a_channel_is_auto_or_a_positive_whole_number() {
    for title in FIRMWARES {
        let catalog = catalog(title);
        let checked = |body: Value| {
            catalog
                .validate("interface channel", HttpMethod::Post, &body)
                .is_ok()
        };
        let channel = |value: Value| checked(json!({ "channel": value }));
        let accepted = [json!("auto"), json!("6"), json!("149"), json!(6_i64)];
        let refused = [
            json!("0"),
            json!("-1"),
            json!("+6"),
            json!("06"),
            json!("6.5"),
            json!(" 6"),
            json!("6 7"),
            json!("abc"),
            json!("number"),
            json!(""),
            json!(0_i64),
            json!(-1_i64),
            json!(6.5_f64),
            json!(true),
            Value::Null,
        ];
        for value in accepted {
            assert!(channel(value.clone()), "{title}: {value}");
        }
        for value in refused {
            assert!(!channel(value.clone()), "{title}: {value}");
        }
        assert!(checked(json!({"auto": true})), "{title}");
        let placeholder = catalog.validate(
            "interface channel",
            HttpMethod::Post,
            &json!({"number": true}),
        );
        assert!(
            matches!(&placeholder, Err(issues) if matches!(issues.as_slice(), [ValidationIssue::UnknownField { field: _, suggestion: _ }])),
            "{title}: {placeholder:?}"
        );
    }
}

/// Todo 34: the schema of that argument says so, instead of listing `number` as a word.
#[test]
fn the_schema_of_a_channel_is_auto_or_a_number() {
    let schema = catalog("5.1.0").to_json_schema("interface channel");

    let shown = schema
        .as_ref()
        .and_then(|found| found.pointer("/properties/channel"))
        .map_or_default(Value::to_string);

    assert!(
        shown.contains("auto") && shown.contains("integer"),
        "{shown}"
    );
    assert!(!shown.contains("number"), "{shown}");
}
