//! Object keys and URL userinfo that carry a secret shape.
//!
//! Every planted value is built at run time so this file passes the repository secret
//! scanner (`tests/no_secrets.rs`). Assertion messages never carry a planted value.

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Anonymizer, PLACEHOLDER};

/// An anonymizer with a fixed key, so failures reproduce.
fn fixed() -> Anonymizer {
    Anonymizer::from_key(Zeroizing::new([7_u8; 64]))
}

/// The anonymized member `key` of `{key: value}`.
fn written(anonymizer: &mut Anonymizer, key: &str, value: &Value) -> Option<Value> {
    anonymizer.json(&json!({ key: value })).ok()
}

/// A URL whose password holds an `@` is cut at the last `@` of the authority: no part of
/// the userinfo survives under an ordinary member name or in free text, the host stays.
///
/// # Panics
///
/// Panics when a part of the userinfo survives or the host changes.
#[test]
fn an_at_sign_inside_a_url_password_does_not_end_the_userinfo() {
    let mut anonymizer = fixed();
    let (user, first, second) = (
        format!("{}-{}", "amber", 41_u8),
        format!("{}-{}", "cedar", 42_u8),
        format!("{}-{}", "birch", 43_u8),
    );
    let url = format!("https://{user}:{first}@{second}@host.example/x");
    let text = format!("GET {url} ok");
    let outputs = [
        written(&mut anonymizer, "note", &json!(url)).map_or_default(|value| value.to_string()),
        anonymizer.text(&text).unwrap_or_default(),
    ];
    for (place, output) in ["member", "free text"].into_iter().zip(&outputs) {
        for part in [&user, &first, &second] {
            assert!(!output.contains(part.as_str()), "{place}: a part survived");
        }
        assert!(output.contains("@host.example/x"), "{place}: the host");
    }
}

/// A key that is itself a secret shape (a token, a PEM block, a URL with userinfo) is
/// replaced (a URL keeps its host, as in a value); its value is kept.
///
/// # Panics
///
/// Panics when a key survives or a value changes.
#[test]
fn a_key_that_is_a_secret_shape_is_redacted_and_its_value_kept() {
    let mut anonymizer = fixed();
    let token = format!("Zq7{}", "kF/+".repeat(10));
    let pem = format!(
        "{}{}{}\n{token}\n{}{}{}",
        "-----", "BEGIN CERTIFICATE", "-----", "-----", "END CERTIFICATE", "-----"
    );
    let url = format!(
        "https://{}-{}:{}-{}@host.example/",
        "amber", 41_u8, "cedar", 42_u8
    );
    let kept_host = "https://<redacted>@host.example/";
    for (shape, key, expected) in [
        ("token", token, PLACEHOLDER),
        ("pem", pem, PLACEHOLDER),
        ("url", url, kept_host),
    ] {
        let output = written(&mut anonymizer, &key, &json!(5_u8));
        assert_eq!(
            output,
            Some(json!({ expected: 5_u8 })),
            "{shape}: the key is replaced and the value kept"
        );
        let text = output.map_or_default(|value| value.to_string());
        assert!(!text.contains(&key), "{shape}: the key survived");
    }
}
