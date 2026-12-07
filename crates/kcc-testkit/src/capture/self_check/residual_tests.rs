//! What no rule can replace is refused, never delivered.
//!
//! A name written percent- or plus-encoded in a URL, a name that is a prefix of text an alias
//! makes or a substring of the marker or of an alias, and an address or a MAC glued to other
//! runs are not replaced by the anonymizer, but the self-check looks for each of them: the
//! capture is refused with exit code 3 and nothing is kept (or the anonymizer withholds the
//! item, which refuses it the same way). One minimal capture per class, each next to the same
//! capture with the text spelled so that the anonymizer replaces it; planted values are built at
//! run time and no message carries one. The last test pins the one silent rename: a key of the
//! firmware that cannot be told from a name.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;

use serde_json::{Value, json};

use super::{
    collision_tests::{checked, refused},
    pipeline_tests::answered,
};
use crate::capture::{Captured, Request};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// What a router answers: `names` teaches the run its identifiers, `note` is one text.
type Answers = (Value, String);

/// A capture of a router whose `show zz names` answer is `names` and whose `show zz note`
/// answer holds `note`.
fn taught((names, note): &Answers) -> Vec<Captured> {
    vec![
        answered(
            "show-zz-names",
            Request::Show("show/zz/names"),
            names.clone(),
        ),
        answered(
            "show-zz-note",
            Request::Show("show/zz/note"),
            json!({"note": note}),
        ),
    ]
}

/// Asserts that every capture of `delivered` passes both checks and every one of `refusals` is
/// refused with exit code 3 and no directory.
///
/// # Panics
///
/// Panics when a capture is refused that should be delivered or the other way round.
fn expect(delivered: &[Answers], refusals: &[Answers]) -> TestResult {
    for (index, answers) in delivered.iter().enumerate() {
        let (outcome, _) = checked(&taught(answers))?;
        assert!(outcome.is_ok(), "delivered case {index} was refused");
    }
    for (index, answers) in refusals.iter().enumerate() {
        assert!(
            refused(&checked(&taught(answers))?),
            "refused case {index} was delivered or refused another way"
        );
    }
    Ok(())
}

/// A name written percent-encoded or plus-encoded, or next to a character whose case folding
/// adds a combining mark, is in the file for the self-check, which decodes and folds.
///
/// # Panics
///
/// Panics when such a capture is delivered or the same name spelled as learned is refused.
#[test]
fn a_name_in_another_spelling_is_refused() -> TestResult {
    let hyphen = format!("labrador-gw{}x", 7_u8);
    let spaced = format!("labrador gw{}x", 7_u8);
    let short = format!("x={}&z", "y");
    expect(
        &[
            (
                json!({"hostname": hyphen}),
                "https://x.example/labrador-gw7x".to_owned(),
            ),
            (
                json!({"hostname": spaced}),
                "https://x.example/?n=labrador gw7x".to_owned(),
            ),
            (json!({"hostname": short}), short.clone()),
        ],
        &[
            (
                json!({"hostname": hyphen}),
                "https://x.example/labrador%2Dgw7x".to_owned(),
            ),
            (
                json!({"hostname": spaced}),
                "https://x.example/?n=labrador+gw7x".to_owned(),
            ),
            (
                json!({"hostname": spaced}),
                "https://x.example/?n=labrador%20gw7x".to_owned(),
            ),
            (json!({"hostname": short}), format!("\u{130}{short}")),
        ],
    )
}

/// A name the replacements spell is refused.
///
/// That is a name that is a prefix of the text an alias makes, a secret that is a substring of
/// the marker and a name that is a substring of an alias. Each is in the file for the
/// self-check: the secret in every marker the capture holds (its text never settles where it
/// meets one), the name in the alias that holds it.
///
/// # Panics
///
/// Panics when such a capture is delivered or an ordinary one is refused.
#[test]
fn a_name_the_replacements_spell_is_refused() -> TestResult {
    let scheme = "https";
    let prefix = json!({"rows": [{"hostname": format!("{scheme}://h")}, {"hostname": "$pw12"}]});
    let rows: Vec<Value> = (1_u8..=12)
        .map(|number| {
            let name = if number == 12 {
                "ost-12".to_owned()
            } else {
                format!("planted-host-{number}")
            };
            json!({"hostname": name})
        })
        .collect();
    expect(
        &[
            (prefix.clone(), "$pw12".to_owned()),
            (
                json!({"rows": [{"hostname": "ost-12"}]}),
                "see ost-12 now".to_owned(),
            ),
        ],
        &[
            (prefix, format!("{scheme}://$pw12")),
            (json!({"password": "redacted"}), "plain text".to_owned()),
            (json!({"password": "redacted"}), "<redacted>".to_owned()),
            (json!({"rows": rows}), "plain text".to_owned()),
        ],
    )
}

/// A learned address or MAC glued to other runs, in a spelling the anonymizer does not rewrite,
/// is refused.
///
/// # Panics
///
/// Panics when such a capture is delivered or the address or MAC alone is refused.
#[test]
fn an_address_glued_to_other_runs_is_refused() -> TestResult {
    let address = format!("{}.0.0.1", 10_u8);
    let mac = ["00", "11", "22", "33", "44", "55"].join(":");
    expect(
        &[
            (json!({"note": address}), address.clone()),
            (json!({"mac": mac}), mac.clone()),
        ],
        &[
            (json!({"note": address}), format!("{address}:0{address}")),
            (json!({"mac": mac}), "a0011.2233.4455".to_owned()),
        ],
    )
}

/// A firmware key that is a sole member is read as a name.
///
/// A key that is the only member of an object that holds an object and equals a registered name
/// cannot be told from the one-entry answer of `show ip http proxy`: it is aliased, and the
/// capture is delivered.
///
/// # Panics
///
/// Panics when the key is kept or the capture is refused.
#[test]
fn a_sole_key_that_holds_an_object_is_read_as_a_name() -> TestResult {
    let name = format!("zzfw{}key", 1_u8);
    let captured = vec![
        answered(
            "rci-root",
            Request::Root,
            json!({"user": {name.clone(): {"tag": ["cli"]}}}),
        ),
        answered(
            "show-zz-one",
            Request::Show("show/zz/one"),
            json!({"wrapper": {name.clone(): {"x": 1_u8}}}),
        ),
    ];
    let (outcome, _) = checked(&captured)?;
    let written: String = outcome?.files.values().cloned().collect();
    assert!(!written.contains(&name), "the sole key was kept");
    Ok(())
}
