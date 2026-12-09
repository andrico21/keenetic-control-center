//! Editing a dynamic DNS profile rewrites its update interval only when the user changes the
//! fields the dialog shows.

use super::{
    ddns_changes::sent,
    ddns_edits::{edit_page, submitted, with_gamma},
};
use crate::support::{outcome::TestResult, page::text};

/// The page under test.
const PAGE: &str = "/ui/r/home/system/ddns";

/// The dialog shows days, hours and minutes: an interval it does not change, seconds and an
/// interval under a minute included, is not rewritten, and one it changes is sent whole.
#[tokio::test]
async fn an_interval_is_rewritten_only_when_its_fields_change() -> TestResult {
    let fixture = with_gamma(
        "noip",
        &["dyndns profile gamma update-interval 0 days 0 hours 10 minutes 30 seconds"],
    )
    .await?;
    let operator = fixture.login("operator").await?;
    let dialog = text(
        fixture
            .get(&format!("{PAGE}/edit?name=gamma"), &operator)
            .await?,
    )
    .await?;
    assert!(dialog.contains("name=\"minutes\""), "{dialog}");

    let domain = edit_page(
        &fixture,
        &submitted(
            "noip",
            &[("domain", "next.example.invalid"), ("minutes", "10")],
        ),
    )
    .await?;
    assert!(domain.contains("data-tone=\"success\""), "{domain}");
    let lines = sent(&fixture);
    assert!(
        lines.len() == 1 && lines.iter().all(|line| line.contains(" domain ")),
        "the interval is left alone: {lines:?}"
    );
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("update-interval 0 days 0 hours 10 minutes 30 seconds")
    );

    let minutes = edit_page(
        &fixture,
        &submitted(
            "noip",
            &[("domain", "next.example.invalid"), ("minutes", "15")],
        ),
    )
    .await?;
    assert!(minutes.contains("data-tone=\"success\""), "{minutes}");
    let resent = sent(&fixture);
    assert_eq!(
        resent.last().map(String::as_str),
        Some("dyndns profile gamma update-interval 0 days 0 hours 15 minutes 0 seconds"),
        "{resent:?}"
    );

    let cleared = edit_page(
        &fixture,
        &submitted("noip", &[("domain", "next.example.invalid")]),
    )
    .await?;
    assert!(cleared.contains("data-tone=\"success\""), "{cleared}");
    assert_eq!(
        sent(&fixture).last().map(String::as_str),
        Some("no dyndns profile gamma update-interval")
    );
    Ok(())
}

/// An interval of under a minute, which the dialog cannot show, stays when another option
/// is edited.
#[tokio::test]
async fn an_interval_under_a_minute_stays_when_another_option_is_edited() -> TestResult {
    let fixture = with_gamma(
        "noip",
        &["dyndns profile gamma update-interval 0 days 0 hours 0 minutes 30 seconds"],
    )
    .await?;

    let page = edit_page(
        &fixture,
        &submitted("noip", &[("domain", "next.example.invalid")]),
    )
    .await?;

    assert!(page.contains("data-tone=\"success\""), "{page}");
    let lines = sent(&fixture);
    assert!(
        lines.len() == 1 && lines.iter().all(|line| line.contains(" domain ")),
        "{lines:?}"
    );
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("update-interval 0 days 0 hours 0 minutes 30 seconds")
    );
    Ok(())
}

/// Typing the zeros of a part the dialog showed empty is not a change of the interval.
#[tokio::test]
async fn a_typed_zero_is_not_a_change_of_the_interval() -> TestResult {
    let fixture = with_gamma(
        "noip",
        &["dyndns profile gamma update-interval 0 days 0 hours 10 minutes 0 seconds"],
    )
    .await?;

    let page = edit_page(
        &fixture,
        &submitted(
            "noip",
            &[
                ("domain", "next.example.invalid"),
                ("days", "0"),
                ("hours", "0"),
                ("minutes", "10"),
            ],
        ),
    )
    .await?;

    assert!(page.contains("data-tone=\"success\""), "{page}");
    let lines = sent(&fixture);
    assert!(
        lines.len() == 1 && lines.iter().all(|line| line.contains(" domain ")),
        "{lines:?}"
    );
    Ok(())
}
