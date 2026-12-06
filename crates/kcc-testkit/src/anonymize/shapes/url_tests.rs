//! URL parameters: a template placeholder is no secret, a real value of a credential
//! parameter is, and replacing twice changes nothing.
//!
//! Planted values are built at run time; no message carries one.

use super::{Tokens, redact};

/// A URL with the query `query`.
fn url(query: &str) -> String {
    format!("{}://dyn.example/nic?{query}", "https")
}

/// `inner` in braces.
fn braced(inner: &str) -> String {
    format!("{{{inner}}}")
}

/// The credential parameter names the query rule knows.
const CREDENTIALS: [&str; 8] = [
    "password", "pass", "pwd", "key", "token", "secret", "apikey", "api_key",
];

/// The value of a credential parameter that a service lists as a placeholder is kept, in
/// every spelling templates use, next to ordinary placeholders.
///
/// # Panics
///
/// Panics when a placeholder is replaced.
#[test]
fn a_template_placeholder_is_no_secret() {
    let values = [
        braced("name"),
        format!("${}", braced("name")),
        "$name".to_owned(),
        braced(&braced("name")),
        braced("ip-address"),
        format!("${}", braced("a.b")),
        "$_x1".to_owned(),
    ];
    let others = format!("hostname={}&ip=${}", braced("hostname"), braced("ip"));
    for name in CREDENTIALS {
        for value in &values {
            let text = url(&format!("{name}={value}&{others}"));
            assert_eq!(redact(&text, Tokens::Redact), text, "{name} with {value}");
        }
    }
}

/// A real value is replaced, whatever else the template holds, and a value that only
/// looks like a placeholder is a real one.
///
/// # Panics
///
/// Panics when a real value is kept or a placeholder replaced.
#[test]
fn a_real_value_of_a_credential_parameter_is_replaced() {
    let real = format!("planted-{}-value", 61_u8);
    let (user, host) = (braced("u"), format!("${}", braced("h")));
    for name in CREDENTIALS {
        assert_eq!(
            redact(
                &url(&format!("user={user}&{name}={real}&host={host}")),
                Tokens::Redact
            ),
            url(&format!("user={user}&{name}=<redacted>&host={host}")),
            "{name} with a real value"
        );
    }
    let name = braced("name");
    let looks_alike = [
        braced(""),
        "{".to_owned(),
        "}".to_owned(),
        "$".to_owned(),
        "${".to_owned(),
        format!("${}", braced("")),
        "$$".to_owned(),
        "{name".to_owned(),
        "name}".to_owned(),
        format!("x{name}"),
        format!("{name}x"),
        "{na{me}".to_owned(),
        braced("na/me"),
        braced("na=me"),
        "$1".to_owned(),
        "$na-me".to_owned(),
    ];
    for value in &looks_alike {
        assert_eq!(
            redact(&url(&format!("password={value}&x=1")), Tokens::Redact),
            url("password=<redacted>&x=1"),
            "{value} is no placeholder"
        );
    }
}

/// A token inside a placeholder-looking value is a token, so the value is no placeholder
/// any more and is replaced as a whole; an empty value holds nothing to hide.
///
/// # Panics
///
/// Panics when a token is kept or an empty value replaced.
#[test]
fn other_rules_still_apply_to_a_placeholder_and_an_empty_value_is_kept() {
    let token = format!("Zq7{}", "kF".repeat(16));
    assert_eq!(
        redact(
            &url(&format!("password={}&x=1", braced(&token))),
            Tokens::Redact
        ),
        url("password=<redacted>&x=1"),
        "a token in braces"
    );
    assert_eq!(
        redact(&url("password=&x=1"), Tokens::Redact),
        url("password=&x=1"),
        "an empty value"
    );
}

/// What was replaced is not replaced again, so what the anonymizer writes is what the
/// self-check accepts.
///
/// The marker does not end the URL it sits in, so a second pass finds the same URLs as the
/// first (a URL inside a query value is read by neither pass).
///
/// # Panics
///
/// Panics when a second pass changes the text or nothing was replaced.
#[test]
fn replacing_twice_changes_nothing() {
    let real = format!("planted-{}-value", 62_u8);
    let marker = "<redacted>";
    let urls = [
        url(&format!("token={real}&x=1")),
        url(&format!("x=1&password={real}")),
        url(&format!("key={real}&pass={real}&pwd={real}#frag")),
        url(&format!(
            "a={}&secret={real}&b=${}&token={marker}&c=1",
            braced("a"),
            braced("b")
        )),
        format!("{}://user:{real}@dyn.example/nic?token={real}&x=1", "https"),
        format!(
            "GET {} ok, then {}",
            url(&format!("token={real}")),
            url(&format!("key={real}"))
        ),
        format!(
            "{}://dyn.example/nic?token={real}&next={}://user:{real}@h/p",
            "https", "ssh"
        ),
    ];
    let long = format!("Zq7{}", "kF".repeat(20));
    let digest = "0a1b2c3d4e5f6789".repeat(3);
    let shifted = [
        url(&format!("password={}", braced(&long))),
        url(&format!("password=${long}&x=1")),
        url(&format!("{long}==password=a")),
        format!("{}://github.com/user/repo/blob/{digest}/README@v1", "https"),
        format!("{}://example.org/api/v1/{long}@host", "https"),
        format!("{}://pkg.example/path/{digest}/file@1.2.3", "https"),
    ];
    for text in urls.into_iter().chain(shifted) {
        let once = redact(&text, Tokens::Redact);
        assert!(once.contains(marker), "something was replaced: {once}");
        assert_eq!(
            redact(&once, Tokens::Redact),
            once,
            "a second pass changed it"
        );
    }
}
