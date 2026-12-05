//! `kcc-capture` redacts credentials, identities and secret shapes under member names it
//! has no list for, and the self-check would refuse a capture that kept one.
//!
//! Every planted value is built at run time so this file passes the repository secret
//! scanner (`tests/no_secrets.rs`). Assertion messages never carry a planted value.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use std::fs;

use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::{
    leaks::{CAPTURE, serve},
    paths::paths_args,
    tests::{TestResult, all_text, run_capture},
};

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

/// The planted credentials, one per name or shape class.
fn credentials() -> Vec<(&'static str, String)> {
    vec![
        ("pin", format!("{}{}", 48_u8, 21_u8)),
        ("pwd", "planted-pwd-7".to_owned()),
        ("pass", "planted-pass-7".to_owned()),
        ("apikey", "planted-apikey-7".to_owned()),
        ("api-key", "planted-api-key-7".to_owned()),
        ("auth-token", "planted-auth-token-7".to_owned()),
        ("access-key", "planted-access-key-7".to_owned()),
        ("blob32", token(32)),
        ("blob60", token(60)),
        ("hex64", hex(64)),
        (
            "url",
            format!(
                "{}://planted-user-7:planted-url-secret-7@ddns.example/nic",
                "https"
            ),
        ),
        (
            "cert",
            format!(
                "{}{} CERTIFICATE{}\n{}\n{}{} CERTIFICATE{}",
                "-----",
                "BEGIN",
                "-----",
                token(64),
                "-----",
                "END",
                "-----"
            ),
        ),
    ]
}

/// The planted identities: account names, an e-mail address and a phone number.
fn identities() -> Vec<(&'static str, String)> {
    vec![
        ("login", "planted-login-7".to_owned()),
        ("identity", "planted-identity-7".to_owned()),
        ("username", "planted-username-7".to_owned()),
        ("email", "planted-person-7@mail.example".to_owned()),
        ("number", format!("+{}", "7".repeat(11))),
    ]
}

/// Credentials and identities under unlisted names never reach a written file.
///
/// Planted credentials, identities and secret shapes in `show rc` answers are gone from every
/// written file; the identities are listed in `--identifiers-out` and the credentials are not;
/// the router's own `index` id stays whole.
#[tokio::test(flavor = "multi_thread")]
async fn credentials_and_identities_under_unlisted_names_are_hidden() -> TestResult {
    let members = |planted: Vec<(&'static str, String)>| {
        planted
            .into_iter()
            .map(|(name, value)| (name.to_owned(), Value::from(value)))
            .collect::<serde_json::Map<String, Value>>()
    };
    let nvox = json!({"entry": Value::Object(
        members(credentials()).into_iter().chain(members(identities())).collect()
    )});
    let id = hex(32);
    let builder = FakeRouter::builder(Profile::default())
        .rc_fixture("/nvox", nvox)
        .rc_fixture(
            "/access-list",
            json!([{"index": id.clone(), "acl": "Home"}]),
        );
    let (address, handle) = serve(builder).await?;
    let scratch = TempDir::new()?;
    let identifiers = scratch.path().join("identifiers.txt");
    let mut extra = paths_args(scratch.path(), "show rc nvox\n")?;
    extra.extend([
        "--identifiers-out".to_owned(),
        identifiers.display().to_string(),
    ]);
    let output = run_capture(address, scratch.path(), &extra).await?;
    handle.shutdown().await?;
    assert!(output.status.success(), "{output:?}");
    let written = all_text(&scratch.path().join("out"))?;
    for (name, value) in credentials().into_iter().chain(identities()) {
        for piece in value.lines().filter(|line| line.len() >= 8) {
            assert!(
                !written.contains(&piece.to_lowercase()),
                "the planted {name} survived"
            );
        }
    }
    for part in ["planted-url-secret-7", "planted-user-7"] {
        assert!(!written.contains(part), "the userinfo of the url survived");
    }
    let listed = fs::read_to_string(&identifiers)?;
    for (name, value) in identities() {
        assert!(
            listed.lines().any(|line| line == value),
            "the planted {name} is listed"
        );
    }
    for (name, value) in credentials() {
        assert!(!listed.contains(&value), "the planted {name} is listed");
    }
    let directory = scratch.path().join("out").join(CAPTURE);
    let tree: Value =
        serde_json::from_str(&fs::read_to_string(directory.join("show-rc-nvox.json"))?)?;
    assert_eq!(
        tree.pointer("/nvox/entry/pin"),
        Some(&json!("<redacted>")),
        "the pin is redacted"
    );
    assert!(
        tree.pointer("/nvox/entry/login")
            .and_then(Value::as_str)
            .is_some_and(|alias| alias.starts_with("user-")),
        "the login is a user alias"
    );
    assert_eq!(
        tree.pointer("/nvox/entry/number")
            .and_then(Value::as_str)
            .map(|alias| alias.starts_with("user-")),
        Some(true),
        "the phone number is a user alias"
    );
    let rows = fs::read_to_string(directory.join("show-rc-access-list.json"))?;
    assert!(rows.contains(&id), "the router's own index id stays whole");
    Ok(())
}
