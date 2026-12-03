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
    help::{Answer, MAX_KEYWORD_BYTES, MAX_KEYWORDS, MAX_TEXT_BYTES, Prefix, decode},
};
use serde_json::{Map, Value, json};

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

/// `count` keywords, each with `description`, as the `command` member of an answer.
fn keywords(count: usize, description: &str) -> Value {
    let mut command = Map::new();
    for index in 0..count {
        drop(command.insert(format!("kw{index:05}"), json!({"description": description})));
    }
    json!({"help":[{"help":{"command": command}}]})
}

/// A router that lists thousands of keywords is read up to the bound, and the answer says
/// the rest was left out; a list at the bound is whole.
#[test]
fn a_long_list_is_read_up_to_the_bound_and_the_answer_says_so() -> TestResult {
    let hostile = decode(&keywords(5_000, "d"), 1)?;
    let answer = hostile.first().ok_or("one answer")?;
    assert_eq!(answer.command.len(), MAX_KEYWORDS, "the bound");
    assert!(answer.truncated, "the answer says it was cut");
    let whole = decode(&keywords(MAX_KEYWORDS, "d"), 1)?;
    let at_the_bound = whole.first().ok_or("one answer")?;
    assert_eq!(
        at_the_bound.command.len(),
        MAX_KEYWORDS,
        "a list at the bound is whole"
    );
    assert!(!at_the_bound.truncated, "and not cut");
    Ok(())
}

/// A description and a hint are cut at a character boundary, and a keyword too long to be
/// a word is left out, with the answer saying so.
#[test]
fn long_text_is_cut_and_a_keyword_too_long_to_be_a_word_is_left_out() -> TestResult {
    let long = "\u{e9}".repeat(MAX_TEXT_BYTES);
    let item = json!({"help":[{"help":{
        "hint": long,
        "command": {
            "ok": {"description": long},
            "x".repeat(MAX_KEYWORD_BYTES + 1): {},
        },
    }}]});
    let answers = decode(&item, 1)?;
    let answer = answers.first().ok_or("one answer")?;
    assert_eq!(
        answer
            .command
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["ok"],
        "the long keyword is left out"
    );
    assert!(answer.truncated, "and the answer says so");
    let description = answer.command.get("ok").ok_or("the description")?;
    assert!(
        !description.is_empty() && description.len() <= MAX_TEXT_BYTES,
        "{} bytes",
        description.len()
    );
    assert!(
        !answer.hint.is_empty() && answer.hint.len() <= MAX_TEXT_BYTES,
        "{} bytes",
        answer.hint.len()
    );
    Ok(())
}
