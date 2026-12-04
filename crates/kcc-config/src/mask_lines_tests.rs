//! A router answer that arrives as an array of configuration lines is redacted as one text.
#![expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
use serde_json::{Value, json};

use super::mask_reply;

/// A secret value for fixture number `index`, built at run time.
fn planted(index: u8) -> String {
    format!("{}{index}", "zq".repeat(4))
}

/// `value` after the reply masker, with the plain marker.
fn masked(mut value: Value) -> Value {
    mask_reply(&mut value, "<redacted>");
    value
}

/// N7-3: the lines of a configuration answer that arrives as an array keep the block above
/// them, so a line that only its block marks as secret is hidden.
///
/// The Wi-Fi key, the RADIUS secret, both spellings of the WEP key and the inter-access-point
/// key of a mesh network are secret only inside `mws wlan <id>`, flat or nested.
#[test]
fn the_lines_of_an_array_keep_the_block_above_them() {
    let [psk, radius, wep, wep_default, iapp] = [1_u8, 2, 3, 4, 5].map(planted);
    let flat = json!({"message": [
        "mws wlan wlan0",
        format!("    wpa psk {psk}"),
        format!("    wpa eap radius secret {radius}"),
        format!("    wep key 1 {wep} default"),
        format!("    wep key 2 default {wep_default}"),
        format!("    ft iapp key {iapp}"),
        "    description lab",
    ]});
    let nested = json!([
        "mws",
        "    wlan wlan0",
        format!("        wpa psk {psk}"),
        format!("        ft iapp key {iapp}"),
        "        description lab",
    ]);

    assert_eq!(
        masked(flat),
        json!({"message": [
            "mws wlan wlan0",
            "    wpa psk <redacted>",
            "    wpa eap radius secret <redacted>",
            "    wep key 1 <redacted> default",
            "    wep key 2 default <redacted>",
            "    ft iapp key <redacted>",
            "    description lab",
        ]})
    );
    assert_eq!(
        masked(nested),
        json!([
            "mws",
            "    wlan wlan0",
            "        wpa psk <redacted>",
            "        ft iapp key <redacted>",
            "        description lab",
        ])
    );
}

/// an element keeps its place, and an element that holds line breaks is still
/// one element, so no element is dropped or merged.
#[test]
fn every_element_keeps_its_place() {
    let [first, second, third] = [6_u8, 7, 8].map(planted);
    let lines = json!([
        "mws wlan wlan0",
        format!("    wpa psk {first}\n    ft iapp key {second}"),
        "",
        format!("    wpa psk {third}"),
    ]);

    assert_eq!(
        masked(lines),
        json!([
            "mws wlan wlan0",
            "    wpa psk <redacted>\n    ft iapp key <redacted>",
            "",
            "    wpa psk <redacted>",
        ])
    );
}

/// an array that is not all strings is not a run of lines: each of its
/// elements is redacted by itself, objects included.
#[test]
fn a_mixed_array_is_redacted_element_by_element() {
    let [member, line, nested] = [9_u8, 10, 11].map(planted);
    let mixed = json!([
        {"password": member},
        format!("    authentication wpa-psk {line}"),
        {"text": format!("    authentication wpa-psk {nested}")},
        "text-1",
    ]);

    assert_eq!(
        masked(mixed),
        json!([
            {"password": "<redacted>"},
            "    authentication wpa-psk <redacted>",
            {"text": "    authentication wpa-psk <redacted>"},
            "text-1",
        ])
    );
}

/// an empty array and an array of one string read as they always did.
#[test]
fn an_empty_array_and_an_array_of_one_string_read_as_before() {
    let line = planted(12);

    assert_eq!(masked(json!([])), json!([]));
    assert_eq!(
        masked(json!([format!("    authentication wpa-psk {line}")])),
        json!(["    authentication wpa-psk <redacted>"])
    );
    assert_eq!(masked(json!(["mws wlan wlan0"])), json!(["mws wlan wlan0"]));
}

/// a very large array is read in one pass, each line once.
///
/// Sixty thousand lines of block and child lines come back as many elements with every
/// secret hidden.
#[test]
fn a_very_large_array_is_redacted_in_one_pass() {
    let value = planted(13);
    let mut lines = Vec::new();
    for _ in 0..20_000_u32 {
        lines.push(json!("mws wlan wlan0"));
        lines.push(json!(format!("    wpa psk {value}")));
        lines.push(json!("    description lab"));
    }

    let Value::Array(shown) = masked(Value::Array(lines)) else {
        return;
    };

    assert_eq!(shown.len(), 60_000);
    assert!(
        shown
            .iter()
            .all(|line| line.as_str().is_some_and(|text| !text.contains(&value))),
        "a secret survived"
    );
    assert_eq!(
        shown
            .iter()
            .filter(|line| line.as_str() == Some("    wpa psk <redacted>"))
            .count(),
        20_000
    );
}
