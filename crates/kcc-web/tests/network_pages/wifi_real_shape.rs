//! The Wi-Fi page on the answers a real router gives: a name-keyed `show interface`, the
//! `{"station": [...]}` envelope of `show associations` and the radios' country codes in
//! `show rc interface`.

use axum::http::StatusCode;
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::{Value, json};

use crate::support::{
    outcome::TestResult,
    page::{body_rows, html, text},
    web::Fixture,
};

/// The page under test.
const PAGE: &str = "/ui/r/home/wifi";

/// The real-shape `show interface` fixture.
const INTERFACES: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// The real-shape `show rc interface` fixture.
const RC_INTERFACES: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-interface.json");

/// The real-shape `show associations` fixture.
const ASSOCIATIONS: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-associations.json");

/// Todo 14: the page lists the radios, access points and connected devices of the
/// real-shape answers, and a device takes its access point's network name, so the filter
/// finds it by that name.
#[tokio::test]
async fn the_page_renders_radios_points_and_devices_of_the_real_answers() -> TestResult {
    let interfaces: Value = serde_json::from_str(INTERFACES)?;
    let associations: Value = serde_json::from_str(ASSOCIATIONS)?;
    let fixture = Fixture::with_router(
        FakeRouter::builder(Profile::default())
            .show_fixture("interface", interfaces)
            .show_fixture("associations", associations)
            .build()?,
    )
    .await?;
    let viewer = fixture.login("viewer").await?;

    let response = fixture.get(PAGE, &viewer).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let page = text(response).await?;
    for shown in [
        "<th scope=\"row\" class=\"mono\" id=\"radio-1\">WifiMaster0</th>",
        "WifiMaster1",
        "WifiMaster1/AccessPoint1",
        "ssid-2",
        "02:00:00:00:14:01",
        "02:00:00:00:14:03",
        "-37 dBm",
    ] {
        assert!(page.contains(shown), "the page misses {shown}");
    }
    let filtered = text(fixture.get(&format!("{PAGE}?q=ssid-1"), &viewer).await?).await?;
    assert!(filtered.contains("1 of 3"), "the device filter: {filtered}");
    assert!(filtered.contains("02:00:00:00:14:01"));
    Ok(())
}

/// A fake router answering the real-shape `show interface` and `show rc interface`, the
/// latter with its `interface` node replaced by `configured` when given.
async fn configured_fixture(configured: Option<Value>) -> TestResult<Fixture> {
    let interfaces: Value = serde_json::from_str(INTERFACES)?;
    let whole: Value = serde_json::from_str(RC_INTERFACES)?;
    let node = match configured {
        Some(node) => node,
        None => whole.get("interface").cloned().ok_or("no interface node")?,
    };
    Fixture::with_router(
        FakeRouter::builder(Profile::default())
            .show_fixture("interface", interfaces)
            .rc_fixture("/interface", node)
            .build()?,
    )
    .await
}

/// The cells of the radio row whose header is `id` in `page`.
fn radio_row(page: &str, id: &str) -> TestResult<Vec<String>> {
    body_rows(page)
        .into_iter()
        .find(|row| row.first().map(String::as_str) == Some(id))
        .ok_or_else(|| format!("no row {id}").into())
}

/// Todo 23 D23r-2: the radios table shows each radio's country code from `show rc
/// interface`, and the page reads that configuration node once, besides the one read of the
/// Wi-Fi networks' `show rc mws` node.
#[tokio::test]
async fn the_radios_show_the_configured_country_code() -> TestResult {
    let fixture = configured_fixture(None).await?;
    let viewer = fixture.login("viewer").await?;
    let before = fixture.handle().request_log().len();

    let page = text(fixture.get(PAGE, &viewer).await?).await?;

    let configuration_reads = fixture
        .handle()
        .request_log()
        .iter()
        .skip(before)
        .filter(|record| record.method().as_str() == "POST" && record.path() == "/rci/")
        .count();
    assert_eq!(
        configuration_reads, 2,
        "one show rc interface read and one show rc mws read"
    );
    assert_eq!(
        radio_row(&page, "WifiMaster0")?.get(5).map(String::as_str),
        Some("ZZ")
    );
    assert_eq!(
        radio_row(&page, "WifiMaster1")?.get(5).map(String::as_str),
        Some("XX")
    );
    Ok(())
}

/// Todo 23 D23r-2: the radio's country dialog starts from the configured code.
#[tokio::test]
async fn the_country_dialog_starts_from_the_configured_code() -> TestResult {
    let fixture = configured_fixture(None).await?;
    let operator = fixture.login("operator").await?;

    let dialog = text(
        fixture
            .get(&format!("{PAGE}/edit/country?name=WifiMaster1"), &operator)
            .await?,
    )
    .await?;

    let prefilled = dialog
        .split("<input")
        .filter_map(|tag| tag.split_once('>').map(|(attributes, _)| attributes))
        .find(|attributes| attributes.contains(" name=\"value\""))
        .and_then(|attributes| attributes.split_once(" value=\""))
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(value, _)| value);
    assert_eq!(prefilled, Some("XX"), "the prefilled code: {dialog}");
    Ok(())
}

/// Todo 23 D23r-2: a configured country code is shown as text, never as markup.
#[tokio::test]
async fn a_configured_country_code_is_escaped() -> TestResult {
    let markup = "<b>zz</b>";
    let fixture = configured_fixture(Some(json!({
        "WifiMaster0": {"country-code": {"code": markup}}
    })))
    .await?;
    let viewer = fixture.login("viewer").await?;

    let page = text(fixture.get(PAGE, &viewer).await?).await?;

    assert_eq!(
        radio_row(&page, "WifiMaster0")?.get(5).cloned(),
        Some(html(markup))
    );
    assert!(!page.contains(markup), "never raw markup");
    Ok(())
}
