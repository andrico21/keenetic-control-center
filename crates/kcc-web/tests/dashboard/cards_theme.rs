//! The Storage and Domain name cards in the dark theme and at narrow widths.
//!
//! They take the page's theme class, carry no inline style, use only classes the
//! stylesheet themes, and keep the volume table in its own horizontal scroll box.

use axum::{
    body::Body,
    http::{Request, header},
};
use kcc_testkit::{FakeRouter, model::Profile};

use super::{card, domain_title, fleet_of, real_media, real_ndns, storage_title};
use crate::support::{outcome::TestResult, page::text};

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
