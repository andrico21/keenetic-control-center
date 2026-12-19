//! Where the readers of a capture find the ids of the mesh networks: the vocabulary's field
//! places and a diagnostic's source place, in the listing of `show mws wlan`.
//!
//! Every planted id is built at run time; no message carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::{Value, json};

use super::wlan_tests::listing;
use crate::capture::render;

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// The root keys of `show mws wlan` are the places of a name-keyed map: a field every network
/// repeats is one place, so it is no word of the firmware.
///
/// # Panics
///
/// Panics when the field is counted once per network.
#[test]
fn a_field_every_network_repeats_is_one_place_of_the_listing() -> TestResult {
    let answer = Value::Object(
        ["amber", "cedar", "birch"]
            .iter()
            .map(|name| (format!("{name}-{}", 7_u8), json!({"zzfield": 1_u8})))
            .collect(),
    );
    let rendered = render(&listing(&answer)?, "KN-1811", "5.2.2");
    assert!(
        !rendered.vocabulary.holds("zzfield"),
        "a field of a row was counted per network"
    );
    Ok(())
}

/// A diagnostic prefers the id's own key in the listing to a text that holds it.
///
/// # Panics
///
/// Panics when the place is not the root's name key.
#[test]
fn the_source_of_an_id_is_the_name_key_of_the_listing() -> TestResult {
    let id = format!("{}-{}", "amber", 41_u8);
    let answer = json!({id.clone(): {"note": format!("see {id} here")}});
    let rendered = render(&listing(&answer)?, "KN-1811", "5.2.2");
    assert_eq!(
        rendered.sources,
        ["show-mws-wlan.* (key)"],
        "the place of the id"
    );
    Ok(())
}
