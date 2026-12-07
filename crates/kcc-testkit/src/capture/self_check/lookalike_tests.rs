//! A name of the router that is spelled like an alias this tool writes.
//!
//! The self-check lists no identifier of the alias shape (`host-7`, `0000-0000`): the aliases
//! the tool writes would match it. A real user, host, SSID, schedule or proxy with such a name
//! is replaced in every value, line, configuration word and name-keyed map, but a key of the
//! firmware spelled like it could not be refused by the self-check, so it is refused by the
//! anonymizer. A name that only starts like an alias is an ordinary name. Planted names are
//! built at run time; no message carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{
    collision_tests::{capture, checked, places, refused},
    pipeline_tests::answered,
};
use crate::capture::{Captured, Item, Raw, RawBody, Request, render};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// Ways the router can register a name: a user, a known host, a proxy, a schedule (each as the
/// key of a name-keyed map of the configuration) and an SSID (a value).
const KINDS: usize = 5;

/// The names spelled like an alias: one per alias class and a zeroed serial.
fn lookalikes() -> [String; 5] {
    [
        format!("host-{}", 7_u8),
        format!("user-{}", 3_u8),
        format!("ssid-{}", 5_u8),
        format!("schedule-{}", 2_u8),
        format!("{0}-{0}", "0".repeat(4)),
    ]
}

/// Names that only start like an alias, so they are ordinary.
fn ordinary() -> [String; 4] {
    [
        format!("host-{}", "printer"),
        format!("user-{}a", 3_u8),
        format!("ssid-{}x", 5_u8),
        format!("schedule-{}", "weekly"),
    ]
}

/// A capture of a router that registers `name` as `kind` and answers `show zz one` with
/// `answer`.
fn registered(kind: usize, name: &str, answer: Value) -> Vec<Captured> {
    if kind < 4 {
        return capture(kind, name, answer);
    }
    vec![
        answered(
            "show-zz-ssid",
            Request::Show("show/zz/ssid"),
            json!({"ssid": name}),
        ),
        answered("show-zz-one", Request::Show("show/zz/one"), answer),
    ]
}

/// The capture of `registered` whose answers also hold `name` as a value, in a line of text and
/// in the words of a running configuration: every place but a key that is a firmware field.
fn elsewhere(kind: usize, name: &str) -> Vec<Captured> {
    let config = format!(
        "! $$$ Model: KN-1811\nip host {name} 192.0.2.7\nip route 0.0.0.0 0.0.0.0 GigabitEthernet0 auto !{name}\n"
    );
    let mut captured = registered(
        kind,
        name,
        json!({"hostname": name, "note": format!("see {name} now")}),
    );
    captured.push((
        Item::new("running-config", Request::RunningConfig),
        Ok(RawBody(Raw::Config(Zeroizing::new(config)))),
    ));
    captured
}

/// A name spelled like an alias that is also a key of the firmware refuses the capture.
///
/// The run exits with code 3 and leaves no directory, whichever way the router registers the
/// name and whichever way the answer holds the key.
///
/// # Panics
///
/// Panics when such a capture is delivered or refused another way.
#[test]
fn a_name_spelled_like_an_alias_that_is_a_firmware_key_refuses_the_capture() -> TestResult {
    for name in lookalikes() {
        for kind in 0..KINDS {
            for (place, answer) in places(&name).into_iter().enumerate() {
                let outcome = checked(&registered(kind, &name, answer))?;
                assert!(
                    refused(&outcome),
                    "kind {kind}, place {place}: a name spelled like an alias was delivered or refused another way"
                );
            }
        }
    }
    Ok(())
}

/// The same names anywhere else are replaced and the capture is delivered.
///
/// Anywhere else is a value, a line of text, a word of the configuration and the key of a
/// name-keyed map; nothing of what the tool writes is taken for a name.
///
/// # Panics
///
/// Panics when such a capture is refused or a name is written.
#[test]
fn a_name_spelled_like_an_alias_is_replaced_everywhere_but_as_a_firmware_key() -> TestResult {
    for name in lookalikes() {
        for kind in 0..KINDS {
            let (outcome, _) = checked(&elsewhere(kind, &name))?;
            let rendered = outcome?;
            let written: String = rendered.files.values().cloned().collect();
            assert!(
                !written.to_lowercase().contains(&name),
                "kind {kind}: a name spelled like an alias was written"
            );
        }
    }
    Ok(())
}

/// A name that only starts like an alias (`host-printer`, `user-3a`) is an ordinary name: it is
/// listed among the identifiers, replaced everywhere and refused as a firmware key by the
/// self-check's own rule.
///
/// # Panics
///
/// Panics when such a name is not listed or replaced, or a key of the firmware spelled like it
/// is delivered.
#[test]
fn a_name_that_only_starts_like_an_alias_is_an_ordinary_name() -> TestResult {
    for name in ordinary() {
        for kind in 0..KINDS {
            let rendered = render(&elsewhere(kind, &name), "KN-1811", "5.1.10");
            assert!(
                rendered
                    .identifiers
                    .iter()
                    .any(|identifier| identifier.value == name),
                "kind {kind}: an ordinary name is not listed"
            );
            let (outcome, _) = checked(&elsewhere(kind, &name))?;
            let written: String = outcome?.files.values().cloned().collect();
            assert!(
                !written.to_lowercase().contains(&name),
                "kind {kind}: an ordinary name was written"
            );
            for (place, answer) in places(&name).into_iter().enumerate() {
                assert!(
                    refused(&checked(&registered(kind, &name, answer))?),
                    "kind {kind}, place {place}: a firmware key spelled like an ordinary name was delivered"
                );
            }
        }
    }
    Ok(())
}
