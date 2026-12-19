//! A name that is also a key of the firmware is never written as an alias.
//!
//! A user, host, proxy or schedule called like a firmware key (`state`, `printer`, `ssid`)
//! must not rewrite that key in every answer that has it: the key stays, the learned name
//! is in the file, and the self-check refuses the capture. A name no firmware key has is
//! still aliased. Planted names are built at run time; no message carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::{Value, json};
use tempfile::TempDir;

use super::{pipeline_tests::answered, self_check};
use crate::capture::{CaptureError, Captured, Rendered, Request, fidelity, render};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// What the two checks said about a capture: the capture or the refusal, and whether the
/// directory was gone afterwards.
pub(super) type Checked = (Result<Rendered, CaptureError>, bool);

/// The names a firmware answer has as a key, once, that a router can also register.
///
/// The self-check refuses each: it is longer than five letters or is no word of the command
/// language (a short one that is such a word is accepted as that key, see `structural_tests`).
const FIRMWARE_KEYS: [&str; 5] = ["state", "printer", "address", "enable", "description"];

/// Renders `captured`, writes it and runs the two checks of `kcc-capture`.
pub(super) fn checked(captured: &[Captured]) -> Result<Checked, Box<dyn Error>> {
    let scratch = TempDir::new()?;
    let rendered = render(captured, "KN-1811", "5.1.10");
    let directory = rendered.write(scratch.path())?;
    let outcome = fidelity::check(&directory, captured, &rendered)
        .and_then(|()| self_check(&directory, &rendered));
    Ok((outcome.map(|()| rendered), directory.exists()))
}

/// The configuration tree that lists `name` as a user, a known host, a proxy or a schedule,
/// by the number `kind`.
pub(super) fn tree(kind: usize, name: &str) -> Value {
    match kind {
        0 => json!({"user": {name: {"tag": ["cli"]}}}),
        1 => json!({"known": {"host": {name: {}}}}),
        2 => json!({"ip": {"http": {"proxy": {name: {"fqdn": "one.example"}}}}}),
        _ => json!({"schedule": {name: {"action": []}}}),
    }
}

/// Where an answer has `key`: as a field of a row, as a scalar next to another member, as an
/// object next to another member, and as the only member, a scalar.
pub(super) fn places(key: &str) -> [Value; 4] {
    [
        json!({"rows": [{key: "up", "size": 1_u8}]}),
        json!({key: "up", "size": 1_u8}),
        json!({key: {"x": 1_u8}, "size": 1_u8}),
        json!({key: "up"}),
    ]
}

/// A capture of a router whose configuration lists `name` and whose `show` answer is `answer`.
pub(super) fn capture(kind: usize, name: &str, answer: Value) -> Vec<Captured> {
    vec![
        answered("rci-root", Request::Root, tree(kind, name)),
        answered("show-zz-one", Request::Show("show/zz/one"), answer),
    ]
}

/// Whether the self-check refused with exit code 3 and left no directory.
pub(super) fn refused(checked: &Checked) -> bool {
    matches!(checked, (Err(error), false) if error.exit_code() == 3)
}

/// A user, host, proxy or schedule called like a firmware key is refused with exit code 3.
///
/// The answer has the key once, whichever way it holds it, the self-check may not skip it, and the
/// directory is deleted.
///
/// # Panics
///
/// Panics when a capture is delivered or refused another way.
#[test]
fn a_name_that_is_also_a_firmware_key_refuses_the_capture() -> TestResult {
    for name in FIRMWARE_KEYS {
        for kind in 0_usize..4 {
            for (place, answer) in places(name).into_iter().enumerate() {
                let outcome = checked(&capture(kind, name, answer))?;
                assert!(
                    refused(&outcome),
                    "kind {kind}, place {place}: a name that is a firmware key was delivered or refused another way"
                );
            }
        }
    }
    Ok(())
}

/// A name no firmware key has stays an alias at every place that is keyed by names: the
/// same capture shapes as above are delivered, the structure kept.
///
/// # Panics
///
/// Panics when such a capture is refused or the name is written.
#[test]
fn a_name_that_is_no_firmware_key_is_still_aliased() -> TestResult {
    let name = format!("planted-friend-{}", 7_u8);
    for kind in 0_usize..4 {
        let answer = json!({"members": {name.clone(): {"rights": ["cli"]}}});
        let (outcome, _) = checked(&capture(kind, &name, answer))?;
        let rendered = outcome?;
        let written: String = rendered.files.values().cloned().collect();
        assert!(
            !written.contains(&name),
            "kind {kind}: the name was written"
        );
    }
    Ok(())
}

/// A long name that is a command word or an argument name of the catalog is never an alias.
///
/// Not even where an answer has it only as the one key of an object that holds an object.
///
/// # Panics
///
/// Panics when such a capture is delivered.
#[test]
fn a_name_that_is_a_firmware_command_word_is_never_an_alias() -> TestResult {
    let word = "network";
    for kind in 0_usize..4 {
        let answer = json!({"wrapper": {word: {"x": 1_u8}}});
        let outcome = checked(&capture(kind, word, answer))?;
        assert!(
            refused(&outcome),
            "kind {kind}: a command word or argument name was aliased"
        );
    }
    Ok(())
}

/// A secret or a serial that a router also lists as a name is never an alias, and the
/// capture is refused because it is in the file.
///
/// # Panics
///
/// Panics when such a capture is delivered or refused another way.
#[test]
fn a_secret_or_a_serial_is_never_an_alias_as_a_key() -> TestResult {
    let secret = format!("planted-secret-{}", 8_u8);
    let serial = format!("planted-serial-{}", 9_u8);
    let captured = vec![
        answered(
            "rci-root",
            Request::Root,
            json!({"known": {"host": {secret.clone(): {}, serial.clone(): {}}}}),
        ),
        answered(
            "show-zz-secrets",
            Request::Show("show/zz/secrets"),
            json!({"password": secret, "serial": serial}),
        ),
        answered(
            "show-zz-one",
            Request::Show("show/zz/one"),
            json!({"members": {secret: {"rights": []}, serial: {"rights": []}}}),
        ),
    ];
    assert!(
        refused(&checked(&captured)?),
        "a secret or a serial was aliased or the capture was refused another way"
    );
    Ok(())
}
