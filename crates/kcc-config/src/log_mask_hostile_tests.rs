//! The log masker against records a client shapes: hostile text, request members it fills,
//! and a property over what surrounds a secret.
#![expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
use proptest::prelude::proptest;
use serde_json::json;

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

/// A closing bracket inside a typed value does not end the `arguments` scope: the member
/// after it is hidden too, in `Debug` text and in its JSON form.
#[test]
fn a_closing_bracket_inside_a_typed_value_does_not_end_its_scope() {
    let (first, second, query) = (planted(30), planted(31), planted(32));
    let debug = format!(
        "DEBUG rmcp::service: params: CallToolRequestParams {{ arguments: Some({{\"prefix\": String(\"{first})}}]{second}\"), \"query\": String(\"{query}\")}}) }}"
    );
    let json = json!({"arguments": {"prefix": format!("{first}]}}){second}"), "query": query}})
        .to_string();
    for record in [debug, json] {
        let masked = mask_record(&record);
        for value in [&first, &second, &query] {
            assert!(
                !masked.contains(value.as_str()),
                "{value} survived: {masked}"
            );
        }
    }
}

/// A tool answer that holds JSON inside JSON inside a `Debug` string is hidden down to the
/// fourth level of escaping, which is the documented depth; a fifth level is not read.
#[test]
fn escaped_text_is_read_four_levels_deep_and_no_deeper() {
    let secret = planted(33);
    let nested = |levels: usize| {
        let text = (0..levels).fold(json!({"password": secret}).to_string(), |text, _| {
            format!("{text:?}")
        });
        format!("DEBUG rmcp::service: response result=Text({text})")
    };
    for levels in 1..=4_usize {
        let record = nested(levels);
        let masked = mask_record(&record);
        assert!(!masked.contains(&secret), "{levels} levels: {masked}");
    }
    let record = nested(5);
    let beyond = mask_record(&record);
    assert!(
        beyond.contains(&secret),
        "the limit moved: the fifth level was read: {beyond}"
    );
}

/// The JSON log line of a `Debug` tool answer whose text holds a JSON string with a secret
/// member: three and four levels of escaping, the depth a real answer has.
#[test]
fn a_json_log_line_of_a_tool_answer_is_hidden_at_levels_three_and_four() {
    let secret = planted(34);
    let embedded = json!({"password": secret}).to_string();
    let tool_text = json!({"op": "read", "value": embedded}).to_string();
    for text in [tool_text.clone(), json!({"value": tool_text}).to_string()] {
        let result = format!("CallToolResult {{ content: [Text({text:?})] }}");
        let line = json!({"level": "DEBUG", "fields": {"message": "response", "result": result}})
            .to_string();
        let masked = mask_record(&line);
        assert!(!masked.contains(&secret), "{masked}");
        assert!(masked.contains("response"), "{masked}");
    }
}

/// The JSON record `record`, masked, which must still be JSON that keeps its `target` member
/// after the value that was hidden.
fn masked_json(record: &str) -> String {
    let masked = mask_record(record).into_owned();
    let parsed: Option<serde_json::Value> = serde_json::from_str(&masked).ok();
    assert!(parsed.is_some(), "the record is no longer JSON: {masked}");
    assert_eq!(
        parsed.as_ref().and_then(|value| value.get("target")),
        Some(&json!("kcc")),
        "{masked}"
    );
    masked
}

/// N7-5: a bare header in a JSON record leaves the record valid JSON.
///
/// A header inside a message string is hidden to the end of that string, a header member
/// with a number is hidden alone, and what follows the hidden value is kept.
#[test]
fn a_bare_header_in_a_json_message_leaves_the_record_valid_json() {
    let token = planted(60);
    for message in [
        format!("sent Authorization: Bearer {token} to host-1"),
        format!("sent Authorization: Bearer {token}"),
        format!("sent Cookie: sid={token}; theme=dark"),
        format!("said \\\"hi\\\" Authorization: Basic {token} \\\"x\\\" end"),
    ] {
        let masked = masked_json(&format!(
            "{{\"level\":\"INFO\",\"fields\":{{\"message\":\"{message}\"}},\"target\":\"kcc\"}}"
        ));
        assert!(!masked.contains(&token), "{masked}");
    }
    let number = (4_000_000_u32 + 711).to_string();
    let masked = masked_json(&format!(
        "{{\"level\":\"INFO\",\"cookie\":{number},\"target\":\"kcc\"}}"
    ));
    assert!(!masked.contains(&number), "{masked}");
}

/// A bare header in a text record is still hidden to the end of its line, quotes after it
/// and all.
#[test]
fn a_bare_header_in_a_text_record_is_hidden_to_the_end_of_its_line() {
    let token = planted(61);
    let record = format!("INFO hyper: Authorization: Bearer {token} to \"host-1\"\nnext");
    assert_eq!(
        mask_record(&record),
        "INFO hyper: Authorization: <redacted>\nnext"
    );
}
