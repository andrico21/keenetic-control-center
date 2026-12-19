//! The Storage and Domain name cards in the dark theme and at narrow widths.
//!
//! They take the page's theme class, carry no inline style, use only classes the
//! stylesheet themes, and keep the volume table in its own horizontal scroll box.

use axum::{
    body::Body,
    http::{Request, header},
};
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::json;

use super::{card, dashboard, domain_title, fleet_of, real_media, real_ndns, storage_title};
use crate::support::{
    outcome::TestResult,
    page::{body_rows, facts, text},
};

/// The shipped stylesheet every class of the cards must be defined in.
const STYLESHEET: &str = include_str!("../../assets/css/app.css");

/// The class names of every `class="..."` attribute in `html`.
fn classes(html: &str) -> Vec<&str> {
    html.split("class=\"")
        .skip(1)
        .filter_map(|rest| rest.split_once('"').map(|(names, _)| names))
        .flat_map(str::split_whitespace)
        .collect()
}

/// Whether the stylesheet has a selector for the class `name`.
fn styled(name: &str) -> bool {
    STYLESHEET.split(&format!(".{name}")).skip(1).any(|after| {
        after
            .chars()
            .next()
            .is_some_and(|next| !(next.is_ascii_alphanumeric() || next == '-' || next == '_'))
    })
}

/// With the dark theme chosen, both cards use only styled classes and no inline style.
///
/// The volume table scrolls inside `table-wrap`, so a narrow screen never scrolls the page
/// sideways.
#[tokio::test]
async fn the_cards_follow_the_theme_and_keep_narrow_widths_inside_themselves() -> TestResult {
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("media", real_media()?)
        .show_fixture("ndns", real_ndns()?)
        .build()?;
    let fixture = fleet_of(fake).await?;
    let browser = fixture.login("viewer").await?;
    let request = Request::get("/ui/r/home")
        .header(
            header::COOKIE,
            format!("{}; kcc_theme=dark", browser.cookie()),
        )
        .body(Body::empty())?;
    let page = text(fixture.send(request).await?).await?;

    assert!(page.contains("class=\"theme-dark\""), "dark theme class");
    let storage = card(&page, &storage_title())?;
    let domain = card(&page, &domain_title())?;
    for (name, html) in [("storage", &storage), ("domain", &domain)] {
        assert!(
            !html.contains(" style="),
            "{name}: no inline style in {html}"
        );
        let unstyled: Vec<&str> = classes(html)
            .into_iter()
            .filter(|class| !styled(class))
            .collect();
        assert!(unstyled.is_empty(), "{name}: unstyled {unstyled:?}");
    }
    let wrapped = storage
        .split_once("<div class=\"table-wrap\">")
        .is_some_and(|(_, inside)| inside.trim_start().starts_with("<table"));
    assert!(wrapped, "volume table in its scroll box: {storage}");
    Ok(())
}

/// The declarations of the stylesheet's rule whose selector is exactly `selector`.
fn rule(selector: &str) -> Option<&'static str> {
    STYLESHEET
        .split_once(&format!("\n{selector} {{"))
        .and_then(|(_, rest)| rest.split_once('}'))
        .map(|(block, _)| block)
}

/// A name with no break opportunity wraps inside its fact row instead of widening the
/// card on a narrow screen.
#[test]
fn a_long_fact_value_wraps_inside_its_row() -> TestResult {
    let declarations = rule(".facts dd").ok_or("no .facts dd rule")?;
    for wanted in ["overflow-wrap: anywhere;", "min-inline-size: 0;"] {
        assert!(declarations.contains(wanted), "{wanted} in {declarations}");
    }
    Ok(())
}

/// A router-reported label or name far longer than any DNS name shows its first 253
/// characters and an ellipsis, so one hostile answer cannot fill the page.
#[tokio::test]
async fn the_cards_cut_a_hostile_name() -> TestResult {
    let long = "a".repeat(10_000);
    let partition = json!({"id": "Partition1", "label": long, "fstype": "ext4",
        "state": "MOUNTED", "total": "2048", "free": "1024"});
    let media = json!({"Media0": {"bus": "usb", "state": "ACTIVE", "size": "2048",
        "partition": {"Partition1": partition}}});
    let ndns = json!({"name": long, "domain": "example.invalid", "booked": long,
        "updated": true});
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("media", media)
        .show_fixture("ndns", ndns)
        .build()?;

    let page = dashboard(fake).await?;

    let cut = format!("{}\u{2026}", "a".repeat(253));
    let label = body_rows(&card(&page, &storage_title())?)
        .into_iter()
        .next()
        .and_then(|row| row.into_iter().next());
    assert_eq!(label.as_deref(), Some(cut.as_str()));
    let name = facts(&card(&page, &domain_title())?)
        .into_iter()
        .next()
        .map(|(_, value)| value);
    assert_eq!(name.as_deref(), Some(cut.as_str()));
    Ok(())
}
