//! The log masker against records a client shapes: hostile text, request members it fills,
//! and a property over what surrounds a secret.
#![expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
use proptest::prelude::proptest;

use super::{mask_record, tests::planted};

/// The opaque `request_state` a client sends back is hidden, the call's own members are not.
#[test]
fn the_request_state_a_client_sends_back_is_hidden() {
    let state = planted(15);
    let record = format!(
        "DEBUG rmcp::service: received request id=3 request=CallToolRequest {{ params: CallToolRequestParams {{ name: \"kcc_rci_help\", arguments: Some({{\"host\": String(\"lab-1\")}}), request_state: Some(\"{state}\") }} }}"
    );
    let masked = mask_record(&record);
    assert!(!masked.contains(&state), "{masked}");
    for shown in ["name: \"kcc_rci_help\"", "\"host\": String(\"lab-1\")"] {
        assert!(masked.contains(shown), "{shown} was hidden: {masked}");
    }
}

/// The free-form `meta` of a request is hidden but for numbers and flags, the tool name stays.
#[test]
fn the_free_meta_of_a_request_is_hidden() {
    let traced = planted(14);
    let record = format!(
        "DEBUG rmcp::service: received request id=3 request=CallToolRequest {{ params: CallToolRequestParams {{ meta: Some(RequestMetaObject {{\"traceparent\": String(\"{traced}\"), \"attempt\": Number(7)}}), name: \"kcc_rci_help\" }} }}"
    );
    let masked = mask_record(&record);
    assert!(!masked.contains(&traced), "{masked}");
    for shown in ["name: \"kcc_rci_help\"", "\"attempt\": Number(7)"] {
        assert!(masked.contains(shown), "{shown} was hidden: {masked}");
    }
}

/// A hostile record cannot crash the masker or keep a secret: very long, unterminated,
/// unbalanced, with line breaks, deep escapes, control bytes and multi-byte text.
#[test]
fn hostile_records_are_masked_without_a_crash() {
    let secret = planted(9);
    let long = "a".repeat(1_000_000);
    for record in [
        format!("{long} password={secret} {long}"),
        format!("password: \"{secret}"),
        format!("password:\n{secret}\nnext"),
        format!("password=\n\t {secret}"),
        format!("{} \"password\": \"{secret}\"", "\\".repeat(10_001)),
        format!("password=\u{43f}\u{430}\u{440}\u{43e}\u{43b}\u{44c}{secret} \u{44f}"),
        format!("\0\u{1}password=\u{7f}{secret}\r\n"),
        format!("arguments: {} secret: {secret}", "{".repeat(100_000)),
        format!("{} secret={secret}", "arguments: {".repeat(50_000)),
        format!("password:{}", "(".repeat(100_000)),
        format!("ns3 {secret}"),
        format!("\"{}\" password={secret}", " ".repeat(100_000)),
    ] {
        let masked = mask_record(&record);
        assert!(
            !masked.contains(&secret),
            "a secret survived a hostile record"
        );
    }
}

proptest! {
    /// Whatever text surrounds it, the value of a `password` member never survives and
    /// the masker never panics.
    #[test]
    fn a_password_member_never_survives_its_surroundings(
        before in ".{0,80}",
        after in ".{0,80}",
        secret in "[a-z0-9]{16}",
    ) {
        let record = format!("{before} password={secret} {after}");
        proptest::prop_assert!(!mask_record(&record).contains(&secret), "{}", record);
        let quoted = format!("{before} \"password\": \"{secret}\" {after}");
        proptest::prop_assert!(!mask_record(&quoted).contains(&secret), "{}", quoted);
    }
}
