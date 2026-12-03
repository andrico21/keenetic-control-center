//! Command completion is bounded in size: what is decoded and shown of a hostile answer,
//! and what the cache keeps in bytes (todo 41 fix round).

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

extern crate alloc;

#[expect(dead_code, reason = "the shared lab; this suite needs part of it")]
#[path = "complete/lab.rs"]
mod lab;

use alloc::sync::Arc;

use kcc_app::complete::{Limits, MAX_SHOWN};
use kcc_rci::help::MAX_KEYWORDS;
use kcc_testkit::FaultInjection;
use lab::{Lab, TestResult, Tick, counting_on};
use serde_json::{Map, Value, json};

/// `count` keywords with a 120 byte description each, as the `command` member of an answer.
fn big(count: usize) -> Value {
    let mut command = Map::new();
    for index in 0..count {
        drop(command.insert(
            format!("kw{index:05}"),
            json!({"description": "d".repeat(120)}),
        ));
    }
    json!({ "command": command })
}

/// How often the router was asked for `prefix`.
fn asked(lab: &Lab, prefix: &str) -> usize {
    lab.helps()
        .iter()
        .filter(|seen| seen.as_str() == prefix)
        .count()
}

/// A router that lists thousands of keywords is read to the bound, the completion says it
/// was cut, and what a console shows is bounded further.
#[tokio::test]
async fn a_hostile_answer_is_cut_before_it_is_kept_and_shown() -> TestResult {
    let lab = Lab::new(FaultInjection::default().help_answer("show ", big(10_000))).await?;
    let completer = counting_on(&Arc::default(), Limits::default());
    let found = completer.complete(lab.target(), "show ").await?;
    assert!(found.items.len() <= MAX_KEYWORDS, "{}", found.items.len());
    assert!(found.truncated, "the completion says the answer was cut");
    assert!(found.shown().len() <= MAX_SHOWN, "{}", found.shown().len());
    assert_eq!(found.tab_line(), None, "no start is claimed for a cut list");
    let document = found.document();
    let listed = document
        .get("completions")
        .and_then(Value::as_array)
        .map(Vec::len)
        .ok_or("completions")?;
    assert!(listed <= MAX_SHOWN, "{listed}");
    assert_eq!(document.get("truncated"), Some(&json!(true)), "{document}");
    lab.handle.shutdown().await?;
    Ok(())
}

/// The cache holds a bounded number of bytes: a level that pushes it over drops the
/// oldest ones, whatever the number of answers.
#[tokio::test]
async fn the_cache_is_bounded_in_bytes() -> TestResult {
    let faults = FaultInjection::default()
        .help_answer("show ", big(400))
        .help_answer("ip ", big(400));
    let lab = Lab::new(faults).await?;
    let tick: Arc<Tick> = Arc::default();
    tick.advance(1_000);
    let completer = counting_on(
        &tick,
        Limits {
            bytes: 100_000,
            ..Limits::default()
        },
    );
    drop(completer.complete(lab.target(), "show ").await?);
    tick.advance(1);
    drop(completer.complete(lab.target(), "ip ").await?);
    tick.advance(1);
    drop(completer.complete(lab.target(), "ip ").await?);
    assert_eq!(asked(&lab, "ip "), 1, "the newest answer is kept");
    drop(completer.complete(lab.target(), "show ").await?);
    assert_eq!(
        asked(&lab, "show "),
        2,
        "the older answer went for the bytes of the newer"
    );
    lab.handle.shutdown().await?;
    Ok(())
}

/// An answer bigger than the whole bound is answered but not kept, and it does not push
/// the answers that fit out either.
#[tokio::test]
async fn an_answer_over_the_whole_byte_bound_is_not_kept() -> TestResult {
    let lab = Lab::new(FaultInjection::default().help_answer("show ", big(400))).await?;
    let completer = counting_on(
        &Arc::default(),
        Limits {
            bytes: 30_000,
            ..Limits::default()
        },
    );
    drop(completer.complete(lab.target(), "").await?);
    let first = completer.complete(lab.target(), "show ").await?;
    assert!(!first.items.is_empty(), "it is still answered");
    drop(completer.complete(lab.target(), "show ").await?);
    assert_eq!(asked(&lab, "show "), 2, "but asked for again");
    assert_eq!(asked(&lab, ""), 1, "and the first word's answer stayed");
    lab.handle.shutdown().await?;
    Ok(())
}
