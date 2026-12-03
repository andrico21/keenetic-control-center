//! Row matching of read-backs: whether a router row holds, contains or is decoded apart
//! from the non-secret fields a verification expects.

use core::mem::discriminant;

use serde_json::Value;

/// Compares requested fields while allowing unrelated router-owned fields.
pub(super) fn contains(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(fields), Value::Object(wanted)) => wanted
            .iter()
            .all(|(key, value)| fields.get(key).is_some_and(|found| contains(found, value))),
        (Value::Array(items), Value::Array(wanted)) => wanted
            .iter()
            .all(|value| items.iter().any(|found| contains(found, value))),
        _ => actual == expected,
    }
}

/// Whether the row `actual` holds every field of `expected` and lacks each field
/// `expected` names as `null`.
pub(super) fn holds(actual: &Value, expected: &Value) -> bool {
    expected.as_object().is_some_and(|wanted| {
        wanted
            .iter()
            .all(|(key, value)| match (actual.get(key), value) {
                (None | Some(Value::Null), Value::Null) => true,
                (Some(found), wanted_value) if !wanted_value.is_null() => {
                    contains(found, wanted_value)
                }
                _ => false,
            })
    })
}

/// Whether the row `actual` holds the fields of `expected` as [`holds`] does and reports its
/// secret `member` as set: a non-empty string or a true marker. The secret is never compared.
pub(super) fn holds_secret(actual: &Value, expected: &Value, member: &str) -> bool {
    holds(actual, expected)
        && match actual.get(member) {
            Some(Value::String(text)) => !text.is_empty(),
            Some(Value::Bool(set)) => *set,
            Some(Value::Null | Value::Number(_) | Value::Array(_) | Value::Object(_)) | None => {
                false
            }
        }
}

/// Whether the row `actual` is decoded as another row than `expected`.
///
/// Decoded means an object that carries each `key` member (every member `expected` names
/// with a value when `key` is empty) with a value, and holds each member `expected` names
/// with a value as a value of the same JSON kind. A row that is not (a bare value, another
/// key, a nested value) may be the expected row in a shape kcc does not read, so it is
/// never another.
pub(super) fn keyed_apart(actual: &Value, expected: &Value, key: &[String]) -> bool {
    let (Some(found), Some(wanted)) = (actual.as_object(), expected.as_object()) else {
        return false;
    };
    let keyed = if key.is_empty() {
        wanted
            .iter()
            .filter(|(_name, value)| !value.is_null())
            .all(|(name, _value)| found.get(name).is_some_and(|member| !member.is_null()))
    } else {
        key.iter()
            .all(|name| found.get(name).is_some_and(|member| !member.is_null()))
    };
    let same_kinds = wanted.iter().all(|(name, value)| {
        value.is_null()
            || found.get(name).is_none_or(|member| {
                member.is_null() || discriminant(member) == discriminant(value)
            })
    });
    keyed && same_kinds && !holds(actual, expected)
}

/// Whether `actual` contains at least one of the `alternatives` objects.
pub(super) fn contains_any(actual: &Value, alternatives: &Value) -> bool {
    alternatives
        .as_array()
        .is_some_and(|wanted| wanted.iter().any(|expected| contains(actual, expected)))
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test assertions report regressions"
)]
mod tests {
    use serde_json::json;

    use super::{contains, contains_any, holds, holds_secret, keyed_apart};

    /// Matching must compare each intended field rather than merely find a row.
    #[test]
    fn named_row_requires_every_requested_field() {
        let actual = json!({"name":"http","enabled":true,"port":8_080_u16});
        assert!(contains(&actual, &json!({"name":"http","enabled":true})));
        assert!(!contains(&actual, &json!({"name":"ssh","enabled":true})));
        assert!(!contains(&actual, &json!({"name":"http","enabled":false})));
        assert!(!contains(&actual, &json!({"security-level":"private"})));
    }

    /// Todo 25: a row holds the expected fields and lacks every field expected as `null`;
    /// an empty text is not missing, and an expectation that is not an object holds nothing.
    #[test]
    fn a_row_holds_the_fields_and_lacks_the_null_ones() {
        let expected = json!({"address":"192.0.2.53","domain":null,"interface":null});
        assert!(holds(&json!({"address":"192.0.2.53"}), &expected));
        assert!(holds(
            &json!({"address":"192.0.2.53","domain":null}),
            &expected
        ));
        assert!(!holds(
            &json!({"address":"192.0.2.53","domain":"","interface":"ISP"}),
            &expected
        ));
        assert!(!holds(
            &json!({"address":"192.0.2.53","interface":"ISP"}),
            &expected
        ));
        assert!(!holds(&json!({"address":"192.0.2.54"}), &expected));
        assert!(!holds(&json!({"domain":null}), &expected));
        assert!(holds(
            &json!({"url":"u","format":"dnsm","port":853_u16}),
            &json!({"url":"u","format":"dnsm"})
        ));
        assert!(!holds(&json!({"address":"192.0.2.53"}), &json!([])));
    }

    /// A row holds a secret when it holds the expected fields and reports the member as set: a
    /// non-empty string or a true marker, whatever the value.
    #[test]
    fn a_row_holds_a_secret_only_when_it_reports_it_set() {
        let expected = json!({"key":"peer-1"});
        for set in [json!("value-1"), json!(true)] {
            assert!(holds_secret(
                &json!({"key":"peer-1","secret":set}),
                &expected,
                "secret"
            ));
        }
        for unset in [
            json!(""),
            json!(false),
            json!(null),
            json!(1_u8),
            json!([]),
            json!({"set":true}),
        ] {
            assert!(
                !holds_secret(&json!({"key":"peer-1","secret":unset}), &expected, "secret"),
                "{unset}"
            );
        }
        assert!(!holds_secret(&json!({"key":"peer-1"}), &expected, "secret"));
        assert!(!holds_secret(
            &json!({"key":"peer-2","secret":"value-1"}),
            &expected,
            "secret"
        ));
    }

    /// Todo 25: an empty text is a value the row holds, not a missing field, on its own.
    #[test]
    fn an_empty_text_is_not_a_missing_field() {
        let expected = json!({"address":"192.0.2.53","domain":null,"interface":null});
        assert!(!holds(
            &json!({"address":"192.0.2.53","domain":""}),
            &expected
        ));
    }

    /// Todo 25: only a decoded row is another row.
    ///
    /// A row is another one only when it is an object carrying the key members and holding
    /// each field expected with a value as a value of the same kind; a field expected as
    /// `null`, or one outside the key, may be absent.
    #[test]
    fn only_a_decoded_row_is_another_row() {
        let plain = json!({"address":"192.0.2.53","domain":null,"interface":null});
        let bound = json!({"address":"192.0.2.53","domain":"","interface":"ISP"});
        let address = ["address".to_owned()];
        for (expected, key) in [
            (&plain, &[][..]),
            (&plain, &address[..]),
            (&bound, &address[..]),
        ] {
            assert!(keyed_apart(&json!({"address":"192.0.2.54"}), expected, key));
            assert!(!keyed_apart(
                &json!({"address":"192.0.2.53","domain":"","interface":"ISP"}),
                &bound,
                key
            ));
            for undecoded in [
                json!("192.0.2.54"),
                json!(null),
                json!([{"address":"192.0.2.54"}]),
                json!({"server":"192.0.2.54"}),
                json!({"address":null}),
                json!({"address":{"value":"192.0.2.54"}}),
                json!({"address":53_u16}),
            ] {
                assert!(!keyed_apart(&undecoded, expected, key), "{undecoded}");
            }
        }
        assert!(keyed_apart(
            &json!({"address":"192.0.2.53","domain":"","interface":"ISP"}),
            &plain,
            &address
        ));
        assert!(keyed_apart(
            &json!({"address":"192.0.2.53"}),
            &bound,
            &address
        ));
        assert!(!keyed_apart(&json!({"address":"192.0.2.53"}), &bound, &[]));
        assert!(!keyed_apart(
            &json!({"address":"192.0.2.53","interface":["ISP"]}),
            &bound,
            &address
        ));
    }

    /// Todo 15: a row matches when it holds the fields of any one alternative, and only then.
    #[test]
    fn a_row_matches_when_it_holds_any_one_alternative() {
        let alternatives = json!([{"cid":"member-1"}, {"id":"member-1"}]);
        assert!(contains_any(
            &json!({"cid":"member-1","model":"model-1"}),
            &alternatives
        ));
        assert!(contains_any(
            &json!({"id":"member-1","online":true}),
            &alternatives
        ));
        assert!(!contains_any(
            &json!({"cid":"member-2","id":"member-2"}),
            &alternatives
        ));
        assert!(!contains_any(&json!({"id":"member-1"}), &json!([])));
        assert!(!contains_any(
            &json!({"id":"member-1"}),
            &json!({"id":"member-1"})
        ));
    }
}
