//! The router's command completion answer (`help`), read leniently and without leaking a
//! value, and the prefix type's `Debug` text (todo 41).

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
#![expect(
    clippy::tests_outside_test_module,
    reason = "this integration-test crate contains only tests"
)]

use core::error::Error;

use kcc_rci::{
    RciError,
    help::{Answer, Prefix, decode},
};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

/// The `[{"help":["show","show "]}]` answer of a KN-1811 on 5.1.10, with synthetic text.
const REAL_SHAPE: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/ui-5.1.10/help-show.json");

fn prefix(text: &str) -> Result<Prefix, Box<dyn Error + Send + Sync>> {
    Ok(Prefix::new(text)?)
}

/// What the router's browser CLI sends and reads: the captured shape decodes, member by
/// member, to a completion, a hint and a keyword to description dictionary.
#[test]
fn the_real_shape_answer_decodes() -> TestResult {
    let captured: Value = serde_json::from_str(REAL_SHAPE)?;
    let item = captured.get(0).ok_or("one answer item")?;
    let answers = decode(item, 2)?;
    let [word, next] = answers.as_slice() else {
        return Err("one answer per prefix".into());
    };
    assert!(word.command.is_empty(), "a whole word lists nothing");
    assert_eq!(
        next.command.keys().map(String::as_str).collect::<Vec<_>>(),
        ["interface", "ip", "version"],
        "the sub-commands, by keyword"
    );
    assert_eq!(
        next.command.get("ip").map(String::as_str),
        Some("Synthetic description of the ip sub-command."),
        "the one-line description"
    );
    Ok(())
}

/// Every member is optional, an unknown one is ignored and an empty dictionary is a valid
/// answer.
#[test]
fn members_are_lenient() -> TestResult {
    let item = json!({"help":[
        {"help":{}},
        {"help":{"command":{},"hint":"{name}","other":["x","y"]}},
        {"help":{"command":{"alpha":{},"beta":{"description":"b","more":true}},"completion":"x"}},
        {"help":{"command":null,"hint":null,"completion":null}},
    ]});
    let answers = decode(&item, 4)?;
    assert_eq!(answers.first(), Some(&Answer::default()), "nothing at all");
    assert_eq!(
        answers.get(1).map(|answer| answer.hint.as_str()),
        Some("{name}"),
        "the hint of the second answer"
    );
    let third = answers.get(2).ok_or("third answer")?;
    assert_eq!(third.completion, "x", "the completion member is read");
    assert_eq!(
        third.command.get("alpha").map(String::as_str),
        Some(""),
        "a keyword without a description reads as empty"
    );
    assert_eq!(
        third.command.get("beta").map(String::as_str),
        Some("b"),
        "the description is read"
    );
    assert_eq!(answers.get(3), Some(&Answer::default()), "nulls are absent");
    Ok(())
}

/// A member of another kind, a missing list or another count is a typed error that holds
/// no value of the answer.
#[test]
fn a_decode_failure_carries_no_router_value() -> TestResult {
    let marker = format!("planted-{}", 7_u16.pow(3));
    for item in [
        json!({"help":[{"help":{"command": marker}}]}),
        json!({"help":[{"help":{"command":{"k": marker}}}]}),
        json!({"help": marker}),
        json!({"help":[{"help":{}}, {"help":{}}], "note": marker}),
        json!({"note": marker}),
    ] {
        let error = decode(&item, 1).err().ok_or("a decode error")?;
        let text = format!("{error} {error:?}");
        assert!(!text.contains(&marker), "{text}");
        assert!(matches!(error, RciError::Decode(_)), "{text}");
    }
    Ok(())
}

/// A prefix never reaches a log line through its `Debug` text.
#[test]
fn the_prefix_debug_text_shows_no_word() -> TestResult {
    let marker = "plantedmarker";
    let text = format!("{:?}", prefix(&format!("user {marker} "))?);
    assert!(!text.contains(marker), "{text}");
    Ok(())
}
