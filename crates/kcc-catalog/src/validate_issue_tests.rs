//! Todo 43a follow-up: the cap on the issues of a body is one for the whole request, and a
//! member name an issue shows carries no control or direction character.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test assertions report a broken validation contract"
)]

use core::error::Error;

use serde_json::{Value, json};

use crate::{
    HttpMethod,
    config_read_bounds_tests::{catalog, unknown_keys},
    ordinary_body_bounds_tests::unknown_fields,
    validate::config_read::MAX_ISSUES,
};

/// The number of issues the 5.1 catalog reports for a POST of `body` to `path`.
fn issue_count(path: &str, body: &Value) -> Result<usize, Box<dyn Error>> {
    Ok(catalog()?
        .validate(path, HttpMethod::Post, body)
        .err()
        .map_or(0, |issues| issues.len()))
}

/// The cap on the issues of a body is one for the request, not one per node.
///
/// A body of two nodes with more unknown keys than the cap reports exactly the cap, whether the
/// two nodes are siblings below a configuration read, at the root of an ordinary body, or below
/// one node.
#[test]
fn the_issue_cap_is_one_for_the_whole_request_and_not_one_per_node() -> Result<(), Box<dyn Error>> {
    let over = MAX_ISSUES + 5;
    let read = json!({"show": {"rc": {"ip": unknown_keys(over), "system": unknown_keys(over)}}});
    assert_eq!(issue_count("", &read)?, MAX_ISSUES, "a configuration read");
    let at_the_root = json!({"ip": unknown_keys(over), "system": unknown_keys(over)});
    assert_eq!(issue_count("", &at_the_root)?, MAX_ISSUES, "the root");
    let below_one_node = json!({"ip": {"hotspot": {
        "host": unknown_keys(over),
        "policy": unknown_keys(over),
    }}});
    assert_eq!(
        issue_count("", &below_one_node)?,
        MAX_ISSUES,
        "below one node"
    );
    Ok(())
}

/// An issue shows a control or direction character of a member name as a replacement.
///
/// A pasted key then cannot drive the terminal or reorder the page, and the rest of the name is
/// shown as it is.
#[test]
fn an_issue_shows_control_and_direction_characters_of_a_member_name_as_replacements()
-> Result<(), Box<dyn Error>> {
    let replaced = '\u{fffd}';
    let cases = [
        ("\u{1b}\u{202e}name", format!("{replaced}{replaced}name")),
        ("a\rb\0c", format!("a{replaced}b{replaced}c")),
        (
            "\u{202a}\u{202b}\u{202c}\u{202d}",
            replaced.to_string().repeat(4),
        ),
        (
            "\u{2066}\u{2067}\u{2068}\u{2069}",
            replaced.to_string().repeat(4),
        ),
        ("\u{7f}\u{85}x", format!("{replaced}{replaced}x")),
        ("\u{436}\u{4e2d}-k", "\u{436}\u{4e2d}-k".to_owned()),
    ];
    for (key, shown) in cases {
        let fields = unknown_fields("ip hotspot host", &json!({ key: {} }))?;
        assert!(fields == [shown.clone()], "{key:?}: {fields:?}");
        let nested = unknown_fields("", &json!({"ip": {"hotspot": {"host": {key: {}}}}}))?;
        assert!(
            nested == [format!("ip.hotspot.host.{shown}")],
            "{key:?}: {nested:?}"
        );
    }
    Ok(())
}
