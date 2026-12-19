//! Credentials, identities and secret shapes under any member name.
//!
//! Every planted value is built at run time so this file passes the repository secret
//! scanner (`tests/no_secrets.rs`). Assertion messages never carry a planted value.

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Anonymizer, IdentifierKind, PLACEHOLDER};

/// An anonymizer with a fixed key, so failures reproduce.
fn fixed() -> Anonymizer {
    Anonymizer::from_key(Zeroizing::new([7_u8; 64]))
}

/// A Base64-alphabet token of `length` characters holding a letter and a digit.
fn token(length: usize) -> String {
    format!("Zq7{}", "kF/+".repeat(length.div_ceil(4)))
        .chars()
        .take(length)
        .collect()
}

/// A hexadecimal digest-like run of `length` characters holding a letter and a digit.
fn hex(length: usize) -> String {
    "0a1b2c3d4e5f6789"
        .repeat(length.div_ceil(16))
        .chars()
        .take(length)
        .collect()
}

/// The anonymized member `key` of `{key: value}`.
fn member(anonymizer: &mut Anonymizer, key: &str, value: &Value) -> Option<Value> {
    let written = anonymizer.json(&json!({ key: value })).ok()?;
    written.get(key).cloned()
}

/// A credential under the names a router or a service uses is replaced, a number is zeroed.
///
/// # Panics
///
/// Panics when a credential survives.
#[test]
fn credential_names_are_redacted_in_any_spelling() {
    let mut anonymizer = fixed();
    for name in [
        "pin",
        "pwd",
        "pass",
        "apikey",
        "api-key",
        "API_KEY",
        "auth-token",
        "access-key",
        "wifi_password",
        "Client-Secret",
        "header-protection-key",
    ] {
        let planted = format!("planted-{}-value", name.len());
        assert_eq!(
            member(&mut anonymizer, name, &json!(planted)),
            Some(json!(PLACEHOLDER)),
            "{name} survived"
        );
    }
    assert_eq!(
        member(&mut anonymizer, "pin", &json!(48_217_u32)),
        Some(json!(0_u8)),
        "a numeric pin is zeroed"
    );
    let learned = anonymizer.identifiers();
    assert!(
        !learned.is_empty()
            && learned
                .iter()
                .all(|found| found.kind == IdentifierKind::Secret),
        "a credential is learned only as a secret"
    );
}

/// Names that only look like a credential keep their value, and so does the `rekey` group.
///
/// # Panics
///
/// Panics when a plain member is redacted.
#[test]
fn near_miss_names_keep_their_values() {
    let mut anonymizer = fixed();
    let plain = json!({
        "key-id": "plain-1", "keepalive": 30_u8, "keyword": "plain-2", "ping": "plain-3",
        "rekey": {"delete-delay": 90_u8, "make-before": true},
        "port-number": "443", "index": "7",
    });
    assert_eq!(anonymizer.json(&plain).ok(), Some(plain), "plain members");
}

/// `login`, `username`, `identity`, `email` and a string `number` become the same `user-N`
/// alias for the same value, and are learned as user names.
///
/// # Panics
///
/// Panics when a value survives, an alias differs or a number changes.
#[test]
fn identity_names_are_aliased_stably_and_learned() {
    let mut anonymizer = fixed();
    let account = "planted-account-17";
    let phone = format!("+{}", "9".repeat(11));
    let written = anonymizer.json(&json!([
        {"login": account, "identity": account, "username": "planted-name-18",
         "email": "planted@mail.example", "number": phone, "multi-login": true},
        {"sip": {"login": account, "number": 5_u8}},
    ]));
    let text = written.as_ref().map_or_default(Value::to_string);
    for planted in [
        account,
        "planted-name-18",
        "planted@mail.example",
        phone.as_str(),
    ] {
        assert!(!text.contains(planted), "an identity survived");
    }
    let alias = |pointer: &str| {
        let document = written.as_ref().ok()?;
        document.pointer(pointer).cloned()
    };
    assert_eq!(
        alias("/0/login"),
        alias("/0/identity"),
        "same value, same alias"
    );
    assert_eq!(
        alias("/0/login"),
        alias("/1/sip/login"),
        "stable across items"
    );
    assert_ne!(
        alias("/0/login"),
        alias("/0/username"),
        "other value, other alias"
    );
    assert_eq!(alias("/1/sip/number"), Some(json!(5_u8)), "a number stays");
    assert_eq!(
        alias("/0/multi-login"),
        Some(json!(true)),
        "a boolean stays"
    );
    let learned = anonymizer.identifiers();
    for planted in [
        account,
        "planted-name-18",
        "planted@mail.example",
        phone.as_str(),
    ] {
        assert!(
            learned
                .iter()
                .any(|found| found.value == planted && found.kind == IdentifierKind::User),
            "an identity is learned as a user"
        );
    }
}

/// A PEM block is replaced under any member name and inside free text.
///
/// # Panics
///
/// Panics when a block, or text around it, is wrong.
#[test]
fn a_pem_block_is_redacted_anywhere() {
    let mut anonymizer = fixed();
    let body = token(64);
    let block = format!(
        "{}{} KEY{}\n{body}\n{}{} KEY{}",
        "-----", "BEGIN PRIVATE", "-----", "-----", "END PRIVATE", "-----"
    );
    assert_eq!(
        member(&mut anonymizer, "cert", &json!(block)),
        Some(json!(PLACEHOLDER)),
        "a block under an unknown member"
    );
    assert_eq!(
        anonymizer.text(&format!("before {block} after")).as_deref(),
        Ok("before <redacted> after"),
        "text around a block stays"
    );
    let open = format!("{}{} KEY{}\n{body}", "-----", "BEGIN PRIVATE", "-----");
    assert_eq!(
        anonymizer.text(&format!("x {open}")).as_deref(),
        Ok("x <redacted>"),
        "a block without an end is redacted to the end"
    );
}

/// The userinfo of a URL and the credential parameters of its query are replaced; the rest
/// of the URL stays.
///
/// # Panics
///
/// Panics when a credential survives or the rest of a URL changes.
#[test]
fn url_credentials_are_redacted() {
    let mut anonymizer = fixed();
    let url =
        |userinfo: &str, query: &str| format!("{}://{userinfo}ddns.example/nic{query}", "https");
    for (case, input, expected) in [
        (
            "user and password",
            url("planted-user:planted-pass@", "?host=a&other=b"),
            url("<redacted>@", "?host=a&other=b"),
        ),
        (
            "user only",
            url("planted-user@", ""),
            url("<redacted>@", ""),
        ),
        (
            "query credentials",
            url("", "?token=planted-tok&api_key=planted-key&x=1#frag"),
            url("", "?token=<redacted>&api_key=<redacted>&x=1#frag"),
        ),
        ("a plain url", url("", "?x=1"), url("", "?x=1")),
    ] {
        assert_eq!(
            member(&mut anonymizer, "url", &json!(input)),
            Some(json!(expected)),
            "{case}"
        );
    }
    assert_eq!(
        anonymizer
            .text(&format!("GET {} ok", url("planted-user:planted-pass@", "")))
            .as_deref(),
        Ok("GET https://<redacted>@ddns.example/nic ok"),
        "free text"
    );
}

/// A token (Base64 of 32 or more characters, or hexadecimal) is redacted under any member
/// name; a shorter run, a word and a digit-only run are not.
///
/// # Panics
///
/// Panics when a token survives or an ordinary value is redacted.
#[test]
fn tokens_are_redacted_under_any_member() {
    let mut anonymizer = fixed();
    for (case, value) in [
        ("base64 of 32", token(32)),
        ("base64 of 60", token(60)),
        ("base64 padded", format!("{}==", token(30))),
        ("hex of 32", hex(32)),
        ("hex of 64", hex(64)),
        ("after a name", format!("name={}", token(40))),
    ] {
        let written = member(&mut anonymizer, "blob", &json!(value));
        let text = written.as_ref().map_or_default(Value::to_string);
        assert!(text.contains(PLACEHOLDER), "{case} survived");
        assert!(
            !text.contains(&token(32)) && !text.contains(&hex(32)),
            "{case} survived"
        );
    }
    for (case, value) in [
        ("31 characters", token(31)),
        ("a word", "k".repeat(40)),
        ("digits", "7".repeat(40)),
        ("a version", "5.1.10-1.rc2".to_owned()),
        ("an interface", "WifiMaster0/AccessPoint0".to_owned()),
    ] {
        assert_eq!(
            member(&mut anonymizer, "blob", &json!(value)),
            Some(json!(value)),
            "{case} is ordinary"
        );
    }
}

/// The router's own `index` and `checksum` ids keep their hexadecimal text, any other
/// member does not.
///
/// # Panics
///
/// Panics when an id changes or a token under another name survives.
#[test]
fn published_ids_keep_their_hexadecimal_text() {
    let mut anonymizer = fixed();
    let id = hex(32);
    for name in ["index", "checksum"] {
        assert_eq!(
            member(&mut anonymizer, name, &json!(id)),
            Some(json!(id)),
            "{name} is kept"
        );
    }
    assert_eq!(
        member(&mut anonymizer, "id", &json!(id)),
        Some(json!(PLACEHOLDER)),
        "the same text under another name"
    );
}
