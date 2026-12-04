//! The log masker: records as `tracing` formats them, and the writer around it.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
use alloc::borrow::Cow;
use std::io::{self, Write as _};

use serde_json::{Value, json};

use super::{LogWriter, mask_record};

/// A value built at run time, standing for a secret.
pub(super) fn planted(salt: u8) -> String {
    format!("p{}x{}", 7_u16.pow(3), u16::from(salt).pow(2))
}

/// A tool call as `rmcp` echoes it at DEBUG: the router and the operation stay readable,
/// numbers and flags too, and every member typed by the user is hidden, whatever its name.
#[test]
fn a_tool_call_echo_keeps_the_router_and_the_operation_and_hides_the_rest() {
    let (secret, typed, other) = (planted(1), planted(2), planted(3));
    let record = format!(
        "2026-12-03T10:00:00.000000Z DEBUG rmcp::service: received request id=2 request=CallToolRequest {{ method: Method, params: CallToolRequestParams {{ meta: None, name: \"kcc_wifi_write\", arguments: Some({{\"host\": String(\"lab-1\"), \"op\": String(\"wpa_psk\"), \"secret\": String(\"{secret}\"), \"prefix\": String(\"user admin password {typed} \"), \"limit\": Number(5), \"confirm\": Bool(true), \"comment\": Null, \"items\": Array [Object {{\"name\": String(\"{other}\")}}]}}), task: None }} }}\n"
    );

    let masked = mask_record(&record);

    for value in [&secret, &typed, &other] {
        assert!(
            !masked.contains(value.as_str()),
            "{value} survived: {masked}"
        );
    }
    for shown in [
        "\"host\": String(\"lab-1\")",
        "\"op\": String(\"wpa_psk\")",
        "\"limit\": Number(5)",
        "\"confirm\": Bool(true)",
        "\"comment\": Null",
        "name: \"kcc_wifi_write\"",
        "received request id=2",
    ] {
        assert!(masked.contains(shown), "{shown} was hidden: {masked}");
    }
    assert!(masked.ends_with('\n'), "the line end is kept");
}

/// A secret-named member is hidden whatever shape the formatter gave it: a field, `Debug`
/// text, JSON text, quoted or bare, with the separators `=`, `:` and `: `.
#[test]
fn secret_named_members_are_hidden_in_every_shape() {
    let secret = planted(4);
    for shape in [
        "password=@",
        "password=\"@ and more\"",
        "password = @",
        "{\"token\": \"@\"}",
        "{\"api-key\":\"@\"}",
        "Login { passwd: Some(\"@ and more\") }",
        "Login { user: \"u\", psk: String(\"@\") }",
        "wpa-psk: @,",
        "--private-key=@",
        "obj { secret: Secret([\"@\", \"@@\"]) }",
        "{\"pin\": Number(@)}",
        "community: @",
        "KEY=@",
    ] {
        let record = format!("INFO kcc::x: message {} tail", shape.replace('@', &secret));
        let masked = mask_record(&record);
        assert!(!masked.contains(&secret), "{shape}: {masked}");
        assert!(masked.contains("<redacted>"), "{shape}: {masked}");
        assert!(
            masked.contains(" tail"),
            "{shape}: the text after it is kept: {masked}"
        );
    }
}

/// `rmcp` writes the answer to a call too: JSON text inside a `Debug` string, a level or two
/// of escapes deep. A record of the JSON log format holds the same text once more.
#[test]
fn escaped_answers_and_json_records_are_masked_at_every_depth() {
    let (secret, typed) = (planted(5), planted(6));
    let answer = json!({"op": "read", "value": {"password": secret, "ssid": "ssid-1"}}).to_string();
    let once = format!("{answer:?}");
    let twice = format!("{once:?}");
    for text in [&answer, &once, &twice] {
        let record = format!(
            "DEBUG rmcp::service: response message id=3 result=CallToolResult {{ content: [Text({text})] }}\n"
        );
        let masked = mask_record(&record);
        assert!(!masked.contains(&secret), "{masked}");
        assert!(
            masked.contains("ssid-1"),
            "what is not a secret stays: {masked}"
        );
    }
    let echo = format!(
        "CallToolRequest {{ arguments: Some({{\"secret\": String(\"{secret}\"), \"prefix\": String(\"{typed}\")}}) }}"
    );
    let record = json!({"timestamp": "t", "level": "DEBUG", "fields": {"message": "received request", "request": echo}, "target": "rmcp::service"}).to_string();
    let masked = mask_record(&record);
    assert!(
        !masked.contains(&secret) && !masked.contains(&typed),
        "{masked}"
    );
    let parsed: Result<Value, _> = serde_json::from_str(&masked);
    assert!(
        parsed.is_ok(),
        "the masked JSON record is still JSON: {masked}"
    );
}

/// The answer of the completion tool repeats the word being typed as `partial`; `rmcp`
/// logs the answer, so that member is hidden wherever it is written.
#[test]
fn the_word_an_answer_repeats_is_hidden() {
    let typed = planted(12);
    let answer = json!({"completions": [], "partial": typed, "source": "router"}).to_string();
    for record in [
        format!("DEBUG rmcp::service: result=Text({answer:?})"),
        format!("DEBUG rmcp::service: result=Text({answer})"),
        format!("DEBUG kcc_app::complete: Completion {{ items: [], partial: \"{typed}\" }}"),
    ] {
        let masked = mask_record(&record);
        assert!(!masked.contains(&typed), "{masked}");
        assert!(masked.contains("<redacted>"), "{masked}");
    }
}

/// The value a `serde` error quotes is hidden, the word `string` in other text is not.
///
/// A client that put a secret in a member of the wrong type sees it echoed in the refusal,
/// which `rmcp` logs.
#[test]
fn the_value_a_serde_error_quotes_is_hidden() {
    let typed = planted(13);
    let message = format!(
        "failed to deserialize parameters: invalid type: string \"{typed}\", expected a boolean"
    );
    for record in [
        format!("DEBUG rmcp::service: result=Text({message:?})"),
        format!("DEBUG rmcp::service: {message}"),
    ] {
        let masked = mask_record(&record);
        assert!(!masked.contains(&typed), "{masked}");
        assert!(masked.contains("expected a boolean"), "{masked}");
    }
    let prose = "WARN kcc: expected a string value, got a string of 5 bytes";
    assert!(matches!(mask_record(prose), Cow::Borrowed(_)), "{prose}");
}

/// A JSON record stays JSON when a secret member is a string, a number or an object, and the
/// members that are not secrets stay as they were.
#[test]
fn a_json_record_stays_json_with_its_secret_members_hidden() {
    let secret = planted(11);
    let record = json!({
        "level": "INFO",
        "fields": {"message": "signed in", "password": secret, "pin": 4321_u16, "token": {"a": "b"}, "router": "lab-1"},
        "target": "kcc"
    })
    .to_string();
    let masked = mask_record(&record);
    let parsed: Value = serde_json::from_str(&masked).unwrap_or(Value::Null);
    assert!(
        parsed.is_object(),
        "the masked record is not JSON: {masked}"
    );
    assert_eq!(
        parsed.pointer("/fields/password"),
        Some(&json!("<redacted>")),
        "{masked}"
    );
    assert_eq!(
        parsed.pointer("/fields/pin"),
        Some(&json!("<redacted>")),
        "{masked}"
    );
    assert_eq!(
        parsed.pointer("/fields/token"),
        Some(&json!("<redacted>")),
        "{masked}"
    );
    assert_eq!(
        parsed.pointer("/fields/router"),
        Some(&json!("lab-1")),
        "{masked}"
    );
    assert_eq!(parsed.pointer("/level"), Some(&json!("INFO")), "{masked}");
}

/// Configuration text with a registered secret is hidden line by line, an `ns3` payload
/// wherever it stands, and the rest of the text stays.
#[test]
fn configuration_lines_and_ns3_payloads_are_hidden() {
    let (secret, blob) = (planted(7), planted(8));
    let block = format!("user admin\n password plain {secret}\n interface x\n");
    for record in [
        format!("DEBUG kcc: text={block:?}"),
        format!("DEBUG kcc: line=\"user admin password plain {secret}\" ok"),
        format!("DEBUG kcc: command ns3 {blob} follows"),
    ] {
        let masked = mask_record(&record);
        assert!(
            !masked.contains(&secret) && !masked.contains(&blob),
            "{masked}"
        );
    }
    let record = format!("DEBUG kcc: text={block:?}");
    let masked = mask_record(&record);
    assert!(
        masked.contains("user admin"),
        "the lines without a secret stay: {masked}"
    );
    assert!(
        mask_record(&format!("x ns3 {blob} follows")).ends_with(" follows"),
        "only the payload goes"
    );
}

/// What holds no secret is returned as it is, without a copy.
#[test]
fn a_record_without_a_secret_is_returned_untouched() {
    for record in [
        "2026-12-03T10:00:00Z DEBUG kcc_rci: request path=/rci/show/version status=200 elapsed_ms=12\n",
        "WARN kcc: key-id=abc pinned=true public-key=abc error=\"failed to connect: refused\"\n",
        "INFO kcc::server: listening on 192.0.2.1:8443\n",
        "",
    ] {
        assert!(matches!(mask_record(record), Cow::Borrowed(_)), "{record}");
    }
}

/// The writer hides the secrets of each record, says it took every byte, and reveals only
/// when told to; a record that is not UTF-8 is masked with replacement characters.
#[test]
fn the_writer_masks_each_record_and_reveals_only_on_request() -> io::Result<()> {
    let secret = planted(10);
    let record = format!("INFO x: password={secret} done\n");
    let mut masked = Vec::new();
    let taken = LogWriter::new(&mut masked, false).write(record.as_bytes())?;
    assert_eq!(taken, record.len(), "every byte was taken");
    assert_eq!(
        String::from_utf8_lossy(&masked),
        "INFO x: password=<redacted> done\n"
    );

    let mut shown = Vec::new();
    LogWriter::new(&mut shown, true).write_all(record.as_bytes())?;
    assert_eq!(
        String::from_utf8_lossy(&shown),
        record,
        "the opt-in writes the record as it is"
    );

    let mut bytes = b"password=".to_vec();
    bytes.extend_from_slice(secret.as_bytes());
    bytes.extend_from_slice(&[0xff, 0xfe]);
    bytes.extend_from_slice(b" end\n");
    let mut lossy = Vec::new();
    LogWriter::new(&mut lossy, false).write_all(&bytes)?;
    let text = String::from_utf8_lossy(&lossy);
    assert!(
        !text.contains(&secret) && text.ends_with(" end\n"),
        "{text}"
    );
    Ok(())
}
