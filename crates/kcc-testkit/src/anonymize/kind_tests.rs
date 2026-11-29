//! The anonymizer keeps every JSON kind: only strings change, so a decoder written from a
//! capture sees the router's kinds.
//!
//! Assertion messages never carry a planted value.

use alloc::collections::BTreeSet;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::Anonymizer;

/// Every path of `value` with its kind; array members share `[]`.
fn kinds(value: &Value) -> BTreeSet<(String, &'static str)> {
    let mut found = BTreeSet::new();
    let mut pending = vec![(value, "$".to_owned())];
    while let Some((node, path)) = pending.pop() {
        let kind = match node {
            Value::Null => "null",
            Value::Bool(_) => "bool",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(members) => {
                pending.extend(members.iter().map(|member| (member, format!("{path}[]"))));
                "array"
            }
            Value::Object(members) => {
                pending.extend(
                    members
                        .iter()
                        .map(|(key, member)| (member, format!("{path}.{key}"))),
                );
                "object"
            }
        };
        let _new: bool = found.insert((path, kind));
    }
    found
}

/// Numbers, booleans and nulls under secret, serial, name and plain keys, at the top and
/// inside a secret object, keep their kind; a secret number is no longer written as the
/// redacted text (todo 23).
///
/// # Panics
///
/// Panics when a path changes its kind or a planted number survives.
#[test]
fn every_json_kind_is_kept() {
    let mut anonymizer = Anonymizer::from_key(Zeroizing::new([7_u8; 64]));
    let raw = json!({
        "psk": 73_519_u32, "nt": 12_u8, "key": true, "token": null,
        "password": {"md5": 86_421_u32, "plain": "planted-secret", "enabled": false},
        "serial": 97_531_u32, "cid": false, "name": 4_u8, "ssid": true,
        "preview": {"size": 16_000_000_u32}, "uptime": 5_u8, "up": true,
    });

    let written = anonymizer.json(&raw).ok();
    let text = written.as_ref().map_or_default(Value::to_string);

    assert_eq!(written.as_ref().map(kinds), Some(kinds(&raw)));
    for planted in ["73519", "86421", "97531", "planted-secret"] {
        assert!(
            !text.contains(planted),
            "a planted secret or serial survived"
        );
    }
    assert_eq!(
        written.and_then(|value| value.pointer("/preview/size").cloned()),
        Some(json!(16_000_000_u32)),
        "a plain number is kept as it was"
    );
}
