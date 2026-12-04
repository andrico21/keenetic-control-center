//! The log masker's rules for what a client types outside `arguments`, a scope that is not an
//! object, the names of keys and headers, and the cap on one record.
#![expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
use alloc::borrow::Cow;
use core::iter::once;

use serde_json::json;

use super::{mask_record, tests::planted};
use crate::{log_scan::MAX_RECORD, secrets::REDACTED};

/// What a client types as the `uri`, the `ref` or the `reason` of a request is hidden.
///
/// That holds in `Debug` text, in the JSON line that holds it, and in the field the library
/// logs a cancellation's `reason` in. A `reason` or `uri` field of kcc's own or of the server
/// kit, in the text or the JSON format, stays readable.
#[test]
fn the_uri_the_ref_and_the_reason_a_client_types_are_hidden() {
    let (uri, reference, reason, wrapped) = (planted(40), planted(41), planted(42), planted(43));
    let (field, field_json) = (planted(51), planted(52));
    let records = [
        format!("DEBUG rmcp::service: received request id=4 request=ReadResourceRequest {{ params: ReadResourceRequestParams {{ meta: None, uri: \"{uri}\" }} }}"),
        format!("DEBUG rmcp::service: received request id=5 request=CompleteRequest {{ params: CompleteRequestParams {{ ref: Resource(ResourceReference {{ uri: \"{reference}\" }}) }} }}"),
        format!("DEBUG rmcp::service: received notification: CancelledNotification {{ params: CancelledNotificationParam {{ request_id: Number(3), reason: Some(\"{reason}\") }} }}"),
        json!({"level": "DEBUG", "fields": {"message": "received request", "request": format!("ReadResourceRequestParams {{ uri: \"{wrapped}\" }}")}}).to_string(),
        format!("INFO rmcp::service: cancelled id=3 reason=\"{field}\"\n"),
        json!({"level": "INFO", "fields": {"message": "cancelled", "id": "3", "reason": field_json}, "target": "rmcp::service"}).to_string(),
    ];
    let typed = [&uri, &reference, &reason, &wrapped, &field, &field_json];
    for (record, value) in records.iter().zip(typed) {
        let masked = mask_record(record);
        assert!(
            !masked.contains(value.as_str()),
            "{value} survived: {masked}"
        );
    }
    assert!(
        mask_record(&records[2]).contains("request_id: Number(3)"),
        "the rest of the notification stays"
    );
    for own in [
        "WARN kcc::server: kcc sign-in refused listener=main reason=\"no account\"\n",
        "{\"level\":\"WARN\",\"fields\":{\"message\":\"refused\",\"reason\":\"no account\"}}",
        "WARN rmcp_server_kit::oauth: JWKS fetch refused uri=https://id.example/jwks reason=\"cap\"\n",
    ] {
        assert!(matches!(mask_record(own), Cow::Borrowed(_)), "{own}");
    }
}

/// A scope that is not an object, an array or a plain string, is hidden whole: it has no
/// member names to read, so the values in it would show.
#[test]
fn an_arguments_value_that_is_not_an_object_is_hidden_whole() {
    let (first, second) = (planted(44), planted(45));
    for record in [
        format!(
            "DEBUG rmcp::service: CallToolRequestParams {{ name: \"kcc_rci_help\", arguments: Some(Array [String(\"{first}\"), String(\"{second}\")]) }}"
        ),
        format!(
            "DEBUG rmcp::service: CallToolRequestParams {{ name: \"kcc_rci_help\", arguments: Some(String(\"{first} {second}\")) }}"
        ),
        format!(
            "DEBUG rmcp::service: CallToolRequestParams {{ name: \"kcc_rci_help\", arguments: Array [String(\"{first}\"), Number(7)] }}, {second}"
        ),
        json!({"name": "kcc_rci_help", "arguments": [first, second]}).to_string(),
        json!({"name": "kcc_rci_help", "arguments": format!("{first} {second}")}).to_string(),
    ] {
        let masked = mask_record(&record);
        assert!(!masked.contains(&first), "{masked}");
        assert!(
            masked.contains("kcc_rci_help"),
            "the tool name stays: {masked}"
        );
    }
    let nothing =
        "DEBUG rmcp::service: CallToolRequestParams { name: \"kcc_rci_help\", arguments: None }";
    assert!(
        matches!(mask_record(nothing), Cow::Borrowed(_)),
        "{nothing}"
    );
}

/// Keys and headers a client or a library can name in other spellings are secrets too.
#[test]
fn the_names_of_keys_credentials_and_headers_are_secrets() {
    let secret = planted(46);
    let quoted = |name: &str| {
        [
            format!("{{\"{name}\": \"{secret}\"}} tail"),
            format!("Login {{ {name}: Some(\"{secret}\") }} tail"),
        ]
    };
    for name in [
        "apiKey",
        "privateKey",
        "pwd",
        "bearer",
        "credential",
        "credentials",
        "jwt",
        "refreshJwt",
    ] {
        let bare = format!("{name}={secret} tail");
        for shape in once(bare).chain(quoted(name)) {
            let record = format!("INFO kcc::x: message {shape}");
            let masked = mask_record(&record);
            assert!(!masked.contains(&secret), "{shape}: {masked}");
            assert!(masked.contains(" tail"), "{shape}: {masked}");
        }
    }
    for name in ["authorization", "Authorization", "cookie", "Set-Cookie"] {
        for shape in quoted(name) {
            let record = format!("INFO kcc::x: message {shape}");
            let masked = mask_record(&record);
            assert!(!masked.contains(&secret), "{shape}: {masked}");
            assert!(masked.contains(" tail"), "{shape}: {masked}");
        }
    }
}

/// An HTTP header written as text, `Authorization: Bearer <token>` or a cookie line, is
/// hidden with everything after its name on that line, so no word of it shows.
#[test]
fn a_bare_authorization_or_cookie_header_is_hidden_to_the_end_of_its_line() {
    let (token, pair) = (planted(47), planted(48));
    for record in [
        format!("TRACE hyper: Authorization: Bearer {token}\nnext line"),
        format!("TRACE hyper: authorization=Basic {token}\nnext line"),
        format!("TRACE hyper: Cookie: sid={token}; theme={pair}\nnext line"),
    ] {
        let masked = mask_record(&record);
        assert!(
            !masked.contains(&token) && !masked.contains(&pair),
            "{masked}"
        );
        assert!(
            masked.ends_with("\nnext line"),
            "the next line stays: {masked}"
        );
    }
}

/// A record above the cap is masked up to it and what follows is hidden whole, so one huge
/// line costs a bounded scan and nothing past the cap can leak.
#[test]
fn a_record_above_the_cap_is_masked_up_to_it_and_hidden_after_it() {
    let (early, late) = (planted(49), planted(50));
    let filler = "a ".repeat(MAX_RECORD);
    let record = format!("INFO x: password={early} {filler}password={late} tail\n");
    let masked = mask_record(&record);
    assert!(
        !masked.contains(&early) && !masked.contains(&late),
        "a secret survived"
    );
    assert!(
        masked.starts_with("INFO x: password=<redacted> a a"),
        "the head is kept"
    );
    assert!(
        masked.ends_with(&format!("{REDACTED}\n")),
        "the cut is marked, the line ends"
    );
    assert!(masked.len() <= MAX_RECORD + 64, "{} bytes", masked.len());
}

/// A megabyte of the shapes that cost the scanner most (names, quotes, escapes) is cut at
/// the cap, a record of exactly the cap is scanned whole, and a cut falls on a character
/// boundary.
#[test]
fn a_hostile_megabyte_is_cut_and_the_cap_itself_is_not() {
    let hostile = "password\"\\ ".repeat(100_000);
    let masked = mask_record(&hostile);
    assert!(
        masked.len() <= MAX_RECORD + REDACTED.len(),
        "{} bytes",
        masked.len()
    );
    let exact = "a".repeat(MAX_RECORD);
    assert!(
        matches!(mask_record(&exact), Cow::Borrowed(_)),
        "the cap itself is scanned"
    );
    let wide = format!("a{}", "\u{e9}".repeat(MAX_RECORD));
    assert!(
        mask_record(&wide).ends_with(REDACTED),
        "a multi-byte record is cut"
    );
}
