//! Command completion for the consoles: answers kept per router and firmware, the bounds
//! of the cache and of the rate, refused lines and what reaches a log (todo 41).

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

#[path = "complete/lab.rs"]
mod lab;

use alloc::sync::Arc;

use kcc_app::complete::{Limits, MAX_LINE_BYTES, Refusal, Target};
use kcc_testkit::{FaultInjection, log_capture};
use lab::{Lab, TestResult, Tick, catalog, counting_on};

/// An answer is kept per router and firmware line until it is old, and not asked again.
#[tokio::test]
async fn answers_are_kept_per_router_and_firmware_until_they_are_old() -> TestResult {
    let lab = Lab::new(FaultInjection::default()).await?;
    let tick: Arc<Tick> = Arc::default();
    tick.advance(1_000);
    let completer = counting_on(&tick, Limits::default());
    drop(completer.complete(lab.target(), "show i").await?);
    assert_eq!(lab.helps().len(), 2, "a cold cache asks each level once");
    drop(completer.complete(lab.target(), "show in").await?);
    assert_eq!(lab.helps().len(), 2, "a hit asks nothing");
    let other_firmware = catalog("5.0.12")?;
    drop(
        completer
            .complete(Target::new("home", &lab.client, &other_firmware), "show i")
            .await?,
    );
    assert_eq!(
        lab.helps().len(),
        4,
        "another firmware line is another answer"
    );
    let other_router = Target::new("cottage", &lab.client, &lab.catalog);
    drop(completer.complete(other_router, "show i").await?);
    assert_eq!(lab.helps().len(), 6, "another router is another answer");
    tick.advance(Limits::default().ttl_seconds - 1);
    drop(completer.complete(lab.target(), "show i").await?);
    assert_eq!(lab.helps().len(), 6, "still fresh");
    tick.advance(1);
    drop(completer.complete(lab.target(), "show i").await?);
    assert_eq!(lab.helps().len(), 8, "old answers are asked for again");
    lab.handle.shutdown().await?;
    Ok(())
}

/// At the bound the oldest answer goes.
#[tokio::test]
async fn the_cache_is_bounded() -> TestResult {
    let lab = Lab::new(FaultInjection::default()).await?;
    let tick: Arc<Tick> = Arc::default();
    tick.advance(1_000);
    let completer = counting_on(
        &tick,
        Limits {
            entries: 2,
            ..Limits::default()
        },
    );
    drop(completer.complete(lab.target(), "").await?);
    tick.advance(1);
    drop(completer.complete(lab.target(), "show ").await?);
    tick.advance(1);
    drop(completer.complete(lab.target(), "ip ").await?);
    tick.advance(1);
    drop(completer.complete(lab.target(), "").await?);
    assert_eq!(
        lab.helps(),
        ["", "show ", "ip ", ""],
        "the first word's answer, the oldest, was dropped for the third"
    );
    tick.advance(1);
    drop(completer.complete(lab.target(), "ip ").await?);
    assert_eq!(
        lab.helps().len(),
        4,
        "the two newest answers were kept: the first word's and `ip`'s"
    );
    drop(completer.complete(lab.target(), "show ").await?);
    assert_eq!(
        lab.helps().last().map(String::as_str),
        Some("show "),
        "the answer of `show` went for the first word's"
    );
    lab.handle.shutdown().await?;
    Ok(())
}

/// A router is asked a bounded number of times in the window; kept answers are free, and
/// the window moves on.
#[tokio::test]
async fn requests_to_a_router_are_rate_limited() -> TestResult {
    let lab = Lab::new(FaultInjection::default()).await?;
    let tick: Arc<Tick> = Arc::default();
    tick.advance(1_000);
    let limits = Limits {
        rate_requests: 3,
        ..Limits::default()
    };
    let completer = counting_on(&tick, limits);
    drop(completer.complete(lab.target(), "show i").await?);
    drop(completer.complete(lab.target(), "ip ").await?);
    assert_eq!(lab.helps().len(), 3, "three requests so far");
    let refused = completer.complete(lab.target(), "system ").await;
    assert_eq!(
        refused.err(),
        Some(Refusal::Limited),
        "the fourth is refused"
    );
    assert_eq!(lab.helps().len(), 3, "a refused completion sends nothing");
    drop(completer.complete(lab.target(), "show i").await?);
    tick.advance(limits.rate_window_seconds);
    drop(completer.complete(lab.target(), "system ").await?);
    assert_eq!(lab.helps().len(), 4, "the window moved on");
    lab.handle.shutdown().await?;
    Ok(())
}

/// A line with a control character or over the bound is refused before any request.
#[tokio::test]
async fn bad_lines_are_refused_before_any_request() -> TestResult {
    let lab = Lab::new(FaultInjection::default()).await?;
    let completer = counting_on(&Arc::default(), Limits::default());
    for line in ["show\u{7} ", "show\n", "show\u{1b}[0m"] {
        let refused = completer.complete(lab.target(), line).await;
        assert_eq!(refused.err(), Some(Refusal::Control), "{line:?}");
    }
    let long = "a".repeat(MAX_LINE_BYTES + 1);
    let refused = completer.complete(lab.target(), &long).await;
    assert_eq!(
        refused.err(),
        Some(Refusal::TooLong),
        "a long line is refused"
    );
    assert!(lab.helps().is_empty(), "nothing was asked");
    assert_eq!(lab.executed(), 0, "nothing ran");
    assert!(
        completer.complete(lab.target(), "show\ti").await.is_ok(),
        "a tab separates words"
    );
    lab.handle.shutdown().await?;
    Ok(())
}

/// No word of a line reaches a log line, on a router that answers and on one that does not.
#[tokio::test]
async fn no_typed_word_reaches_a_log_line() -> TestResult {
    let (captured, _guard) = log_capture::start();
    for faults in [
        FaultInjection::default(),
        FaultInjection::default().help_unknown(),
    ] {
        let lab = Lab::new(faults).await?;
        let completer = counting_on(&Arc::default(), Limits::default());
        for line in [
            "user plantedmarkerx password plantedsecretx ",
            "plantedmarkerx",
            "show plantedmarkerx",
        ] {
            drop(completer.complete(lab.target(), line).await?);
        }
        lab.handle.shutdown().await?;
    }
    let text = captured.text();
    assert!(
        !text.contains("plantedmarkerx") && !text.contains("plantedsecretx"),
        "{text}"
    );
    Ok(())
}
