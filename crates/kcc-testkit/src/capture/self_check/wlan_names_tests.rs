//! A mesh network id that clashes with the firmware's words or sits in a map nobody registered:
//! the self-check is as strict as it is for any other name.
//!
//! Every planted id is built at run time or taken from the offline command catalog; no message
//! carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::json;

use super::{
    collision_tests::{checked, refused},
    pipeline_tests::answered,
    structural_tests::{command_word, data_word},
    wlan_tests::{delivered, file, keys_at, network, other_word},
};
use crate::capture::Request;

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// A name equal to an id that is the key of another map is still refused: only the maps the
/// anonymizer knows are registered.
///
/// # Panics
///
/// Panics when such a capture is delivered or refused another way.
#[test]
fn an_id_that_is_a_key_of_an_unregistered_map_still_refuses_the_capture() -> TestResult {
    let (first, second) = (data_word()?, other_word());
    for answer in [
        json!({"mws": {"zone": {first.clone(): network(), second.clone(): network()}}}),
        json!({"wlan": {first.clone(): network(), second.clone(): network()}}),
        json!({"zz": {first.clone(): network(), second: network()}}),
    ] {
        let captured = vec![
            answered(
                "show-interface",
                Request::Show("show/interface"),
                json!({"Bridge0": {"description": first}}),
            ),
            answered("rci-root", Request::Root, answer),
        ];
        assert!(
            refused(&checked(&captured)?),
            "a data key was delivered or refused another way"
        );
    }
    Ok(())
}

/// An id spelled like a short word of the command language is aliased as a key and the
/// firmware key of the same spelling stays, as for every other name.
///
/// # Panics
///
/// Panics when the capture is refused, the id is written or the field is renamed.
#[test]
fn an_id_spelled_like_a_short_command_word_keeps_the_field_and_loses_the_name() -> TestResult {
    let (word, second) = (command_word(4..=5)?, other_word());
    let both = json!({word.clone(): {word.clone(): true}, second: network()});
    let captured = vec![
        answered(
            "show-interface",
            Request::Show("show/interface"),
            json!({"Bridge0": {"description": word}}),
        ),
        answered("rci-root", Request::Root, json!({"mws": {"wlan": both}})),
    ];
    let rendered = delivered(checked(&captured)?)?;
    let tree = file(&rendered, "rci-root.json")?;
    let aliases = keys_at(&tree, "/mws/wlan");
    assert_eq!(aliases.len(), 2, "two ids, two aliases");
    assert!(
        aliases.iter().all(|alias| alias.starts_with("host-")),
        "the id was kept as a key"
    );
    assert!(
        aliases
            .iter()
            .any(|alias| tree.pointer(&format!("/mws/wlan/{alias}/{word}")).is_some()),
        "the field was renamed"
    );
    Ok(())
}

/// An id spelled like a long word of the command language is refused where an answer has that
/// word as a firmware key: the same rule as for any other name.
///
/// # Panics
///
/// Panics when such a capture is delivered or refused another way.
#[test]
fn an_id_spelled_like_a_long_command_word_still_refuses_the_firmware_key() -> TestResult {
    let word = command_word(7..=9)?;
    let captured = vec![
        answered(
            "show-interface",
            Request::Show("show/interface"),
            json!({"Bridge0": {"description": word}}),
        ),
        answered(
            "rci-root",
            Request::Root,
            json!({"mws": {"wlan": {word.clone(): network()}}}),
        ),
        answered(
            "show-zz-one",
            Request::Show("show/zz/one"),
            json!({"zz": {word: "up", "size": 1_u8}}),
        ),
    ];
    assert!(
        refused(&checked(&captured)?),
        "a long firmware word was delivered as a name or refused another way"
    );
    Ok(())
}
