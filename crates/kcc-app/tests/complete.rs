//! Command completion for the consoles: levels asked in confirmed keywords only, a value
//! never sent, and the catalog answering when the router cannot (todo 41).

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

use kcc_app::complete::{Limits, Source, Target};
use kcc_testkit::FaultInjection;
use lab::{Lab, TestResult, Tick, counting_on};
use serde_json::json;

/// A word being typed is completed from the keywords the router listed, and only those
/// keywords were asked about.
#[tokio::test]
async fn a_partial_word_is_completed_from_the_routers_list() -> TestResult {
    let lab = Lab::new(FaultInjection::default()).await?;
    let completer = counting_on(&Arc::default(), Limits::default());
    let found = completer.complete(lab.target(), "show i").await?;
    assert_eq!(found.source, Source::Router, "the router answered");
    assert_eq!(found.words, ["show"], "the command words");
    assert_eq!(found.partial, "i", "the word being typed");
    assert!(
        !found.items.is_empty()
            && found
                .items
                .iter()
                .all(|item| item.keyword.starts_with('i') && !item.description.is_empty()),
        "{:?}",
        found.items
    );
    assert_eq!(
        lab.helps(),
        ["", "show "],
        "the first word, then what follows `show`: the word being typed is not sent"
    );
    assert_eq!(lab.executed(), 0, "completing runs no command");
    let single = completer.complete(lab.target(), "show vers").await?;
    assert_eq!(
        single.tab_line().as_deref(),
        Some("show version "),
        "Tab takes the only match"
    );
    assert_eq!(
        single.line_with("version"),
        "show version ",
        "the line that takes the keyword"
    );
    lab.handle.shutdown().await?;
    Ok(())
}

/// Tab leaves the longest start the keywords share, and nothing when that adds nothing.
#[tokio::test]
async fn tab_completes_the_shared_start_of_several_keywords() -> TestResult {
    let lab = Lab::new(FaultInjection::default().help_answer(
        "show ",
        json!({"command":{"interface":{"description":"a"},"internet":{"description":"b"},"ip":{"description":"c"}}}),
    ))
    .await?;
    let completer = counting_on(&Arc::default(), Limits::default());
    let narrowed = completer.complete(lab.target(), "show in").await?;
    assert_eq!(
        narrowed.tab_line().as_deref(),
        Some("show inter"),
        "Tab leaves the shared start"
    );
    let wide = completer.complete(lab.target(), "show i").await?;
    assert_eq!(wide.items.len(), 3, "three keywords start with i");
    assert_eq!(wide.tab_line(), None, "`i` is all they share");
    lab.handle.shutdown().await?;
    Ok(())
}

/// A value is never sent: the first word the router did not list as a keyword ends the
/// walk, whatever follows it.
#[tokio::test]
async fn an_argument_value_and_what_follows_it_are_never_sent() -> TestResult {
    let lab = Lab::new(FaultInjection::default()).await?;
    let completer = counting_on(&Arc::default(), Limits::default());
    let found = completer
        .complete(lab.target(), "user plantedname password plantedsecret ")
        .await?;
    assert_eq!(found.words, ["user"], "only the command word was confirmed");
    assert!(found.items.is_empty(), "nothing is offered at a value");
    assert_eq!(found.hint, "{name}", "the router's hint of the position");
    assert_eq!(lab.helps(), ["", "user "], "only command words were sent");
    for line in [
        "interface plantedname ip address 192.0.2.1 ",
        "ip hotspot host 02:00:00:00:00:01 ",
        "show plantedword",
    ] {
        drop(completer.complete(lab.target(), line).await?);
    }
    assert!(
        lab.helps().iter().all(|prefix| !prefix.contains("planted")
            && !prefix.contains("192.0.2")
            && !prefix.contains("02:00")),
        "{:?}",
        lab.helps()
    );
    lab.handle.shutdown().await?;
    Ok(())
}

/// A router that has no `help` is answered from the catalog, labelled so, and not asked
/// again for a while.
#[tokio::test]
async fn a_router_without_help_is_answered_from_the_catalog() -> TestResult {
    let lab = Lab::new(FaultInjection::default().help_unknown()).await?;
    let tick: Arc<Tick> = Arc::default();
    tick.advance(1_000);
    let completer = counting_on(&tick, Limits::default());
    let found = completer.complete(lab.target(), "show i").await?;
    assert_eq!(found.source, Source::Catalog, "the catalog answered");
    assert_eq!(
        found.words,
        ["show"],
        "the catalog walk confirms the same word"
    );
    assert!(
        !found.items.is_empty() && found.items.iter().all(|item| item.keyword.starts_with('i')),
        "keywords from the catalog: {:?}",
        found.items
    );
    assert!(
        found
            .items
            .iter()
            .any(|item| item.keyword == "interface"
                && item.description == "display interface status"),
        "the catalog gives the router's description of `show interface`: {:?}",
        found.items
    );
    let negated = completer.complete(lab.target(), "no i").await?;
    assert!(
        negated
            .items
            .iter()
            .any(|item| item.keyword == "ip" && item.description == "configure IP parameters"),
        "a `no` form keyword has its command's description: {:?}",
        negated.items
    );
    assert_eq!(lab.helps(), [""], "asked once, then silent");
    let again = completer.complete(lab.target(), "show in").await?;
    assert_eq!(
        again.source,
        Source::Catalog,
        "still the catalog while the router is silent"
    );
    assert_eq!(lab.helps().len(), 1, "a silent router is not asked");
    tick.advance(Limits::default().silence_seconds);
    drop(completer.complete(lab.target(), "show in").await?);
    assert_eq!(lab.helps().len(), 2, "asked again after the silence");
    let value = completer
        .complete(lab.target(), "interface Bridge0 ")
        .await?;
    assert!(
        value.items.is_empty() && value.hint == "{name}",
        "a value position lists no keyword and shows its hint"
    );
    assert_eq!(value.words, ["interface"], "the walk stops at the value");
    lab.handle.shutdown().await?;
    Ok(())
}

/// A router that cannot be reached is answered from the catalog too.
#[tokio::test]
async fn an_unreachable_router_is_answered_from_the_catalog() -> TestResult {
    let Lab {
        handle,
        client,
        catalog,
    } = Lab::new(FaultInjection::default()).await?;
    handle.shutdown().await?;
    let completer = counting_on(&Arc::default(), Limits::default());
    let found = completer
        .complete(Target::new("home", &client, &catalog), "show i")
        .await?;
    assert_eq!(
        found.source,
        Source::Catalog,
        "the catalog answers for an unreachable router"
    );
    assert!(!found.items.is_empty(), "keywords are offered");
    Ok(())
}
