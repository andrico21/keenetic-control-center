//! The dashboard's Storage and Domain name cards over the real KN-1811 5.1.10 shapes of
//! `show media` and `show ndns`, the poller's default-cadence reads.

use core::{str, time::Duration};

use futures_util::StreamExt as _;
use kcc_i18n::{format, keys, locale::Locale};
use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
use serde_json::{Value, json};
use tokio::time::{Instant, timeout_at};

use crate::support::{
    build::{Setup, Wiring},
    outcome::TestResult,
    page::{body_rows, en, en_with, facts, text},
    web::Fixture,
};

#[path = "cards_theme.rs"]
mod theme;

/// The captured `show media` shape with synthetic values.
fn real_media() -> TestResult<Value> {
    Ok(serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-media.json"
    ))?)
}

/// The captured `show ndns` shape with synthetic values.
fn real_ndns() -> TestResult<Value> {
    Ok(serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ndns.json"
    ))?)
}

/// The Web UI over one router `home` built from `fake`.
async fn fleet_of(fake: FakeRouter) -> TestResult<Fixture> {
    Setup {
        routers: vec![("home", fake)],
        wiring: Wiring::Fleet,
        ..Setup::default()
    }
    .build()
    .await
}

/// The dashboard of `home` as `viewer`.
async fn dashboard(fake: FakeRouter) -> TestResult<String> {
    let fixture = fleet_of(fake).await?;
    let browser = fixture.login("viewer").await?;
    text(fixture.get("/ui/r/home", &browser).await?).await
}

/// The section of `page` titled `title`, up to its end.
fn card(page: &str, title: &str) -> TestResult<String> {
    let (_, after) = page
        .split_once(&format!(">{title}</h2>"))
        .ok_or_else(|| format!("no card {title} in {page}"))?;
    let (card, _) = after.split_once("</section>").ok_or("card is not closed")?;
    Ok(card.to_owned())
}

/// The Storage card title.
fn storage_title() -> String {
    en(keys::WEB_SYSTEM_STORAGE_TITLE)
}

/// The Domain name card title.
fn domain_title() -> String {
    en(keys::WEB_DASHBOARD_DOMAIN_TITLE)
}

/// The usage text of `used` of `total` bytes in English.
fn usage(used: u64, total: u64) -> String {
    let percent = used.saturating_mul(100).checked_div(total).unwrap_or(0);
    en_with(
        keys::WEB_DASHBOARD_STORAGE_USAGE,
        &[
            ("used", &format::bytes(Locale::En, used)),
            ("percent", &format::percent(Locale::En, percent)),
        ],
    )
}

/// The captured medium shows one volume: its label, used space (total less free) with its
/// share, free space and size.
#[tokio::test]
async fn the_storage_card_lists_the_volumes_of_a_real_shaped_answer() -> TestResult {
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("media", real_media()?)
        .build()?;

    let page = dashboard(fake).await?;

    let rows = body_rows(&card(&page, &storage_title())?);
    let expected = vec![vec![
        "volume-1".to_owned(),
        usage(0x30_0000, 0x40_0000),
        format::bytes(Locale::En, 0x10_0000),
        format::bytes(Locale::En, 0x40_0000),
    ]];
    assert_eq!(rows, expected);
    Ok(())
}

/// Ten volumes show the first six and say how many there are.
#[tokio::test]
async fn the_storage_card_shows_at_most_six_volumes() -> TestResult {
    let media: serde_json::Map<String, Value> = (1..=10_u8)
        .map(|index| {
            let partition = json!({"id": "Partition1", "label": format!("volume-{index}"),
                "fstype": "ext4", "state": "MOUNTED", "total": "2048", "free": "1024"});
            (
                format!("Media{index:02}"),
                json!({"bus": "usb", "state": "ACTIVE", "size": "2048",
                    "partition": {"Partition1": partition}}),
            )
        })
        .collect();
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("media", Value::Object(media))
        .build()?;

    let page = dashboard(fake).await?;

    let storage = card(&page, &storage_title())?;
    let labels: Vec<String> = body_rows(&storage)
        .into_iter()
        .filter_map(|row| row.into_iter().next())
        .collect();
    assert_eq!(
        labels,
        [
            "volume-1", "volume-2", "volume-3", "volume-4", "volume-5", "volume-6"
        ]
    );
    let more = en_with(
        keys::WEB_DASHBOARD_STORAGE_MORE,
        &[("shown", "6"), ("total", "10")],
    );
    assert!(storage.contains(&more), "{more} in {storage}");
    Ok(())
}

/// A router with no medium says so in the card.
#[tokio::test]
async fn the_storage_card_says_when_no_storage_is_mounted() -> TestResult {
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("media", json!({}))
        .build()?;

    let page = dashboard(fake).await?;

    let storage = card(&page, &storage_title())?;
    assert!(
        storage.contains(&en(keys::WEB_SYSTEM_STORAGE_NO_MEDIA)),
        "{storage}"
    );
    assert!(body_rows(&storage).is_empty(), "{storage}");
    Ok(())
}

/// Failing `show media` and `show ndns` reads give each card its own "not available" note,
/// distinct from an empty answer, and the rest of the dashboard still renders.
#[tokio::test]
async fn failing_card_reads_show_not_available_and_keep_the_dashboard() -> TestResult {
    let faults = FaultInjection::default()
        .fail_read_matching("show/media", 100)
        .fail_read_matching("show/ndns", 100);
    let fake = FakeRouter::builder(Profile::default())
        .faults(faults)
        .build()?;

    let page = dashboard(fake).await?;

    let storage = card(&page, &storage_title())?;
    assert!(
        storage.contains(&en(keys::WEB_DASHBOARD_STORAGE_UNAVAILABLE)),
        "{storage}"
    );
    assert!(
        !storage.contains(&en(keys::WEB_SYSTEM_STORAGE_NO_MEDIA)),
        "{storage}"
    );
    let domain = card(&page, &domain_title())?;
    assert!(
        domain.contains(&en(keys::WEB_DASHBOARD_DOMAIN_UNAVAILABLE)),
        "{domain}"
    );
    assert!(
        !domain.contains(&en(keys::WEB_SYSTEM_KEENDNS_NONE)),
        "{domain}"
    );
    assert!(
        card(&page, &en(keys::DOMAINS_SYSTEM)).is_ok(),
        "system panel"
    );
    Ok(())
}

/// The captured KeenDNS state shows the full name and that its addresses are up to date.
#[tokio::test]
async fn the_domain_card_shows_the_booked_name_and_its_update_state() -> TestResult {
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("ndns", real_ndns()?)
        .build()?;

    let page = dashboard(fake).await?;

    let shown = facts(&card(&page, &domain_title())?);
    let expected = vec![
        (
            en(keys::WEB_SYSTEM_KEENDNS_NAME),
            "host-1.example.invalid".to_owned(),
        ),
        (
            en(keys::WEB_DASHBOARD_DOMAIN_ADDRESSES),
            en(keys::WEB_DASHBOARD_DOMAIN_UPDATED),
        ),
    ];
    assert_eq!(shown, expected);
    Ok(())
}

/// An empty `booked` text (5.1.10's "no name") shows that no name is booked, whatever
/// `name` still holds, and an update still pending shows as such on a booked name.
#[tokio::test]
async fn the_domain_card_tells_an_unbooked_name_from_a_pending_update() -> TestResult {
    let unbooked = json!({"name": "host-1", "domain": "example.invalid", "booked": "",
        "updated": false, "access": "cloud"});
    let page = dashboard(
        FakeRouter::builder(Profile::default())
            .show_fixture("ndns", unbooked)
            .build()?,
    )
    .await?;
    let domain = card(&page, &domain_title())?;
    assert!(
        domain.contains(&en(keys::WEB_SYSTEM_KEENDNS_NONE)),
        "{domain}"
    );
    assert!(!domain.contains("host-1"), "{domain}");

    let pending = json!({"name": "host-1", "domain": "example.invalid", "booked": "host-1",
        "updated": false, "access": "cloud"});
    let pending_page = dashboard(
        FakeRouter::builder(Profile::default())
            .show_fixture("ndns", pending)
            .build()?,
    )
    .await?;
    let shown = facts(&card(&pending_page, &domain_title())?);
    assert_eq!(
        shown.get(1).map(|(_, value)| value.as_str()),
        Some(en(keys::WEB_DASHBOARD_DOMAIN_PENDING).as_str()),
        "{shown:?}"
    );
    Ok(())
}

/// The live region the dashboard stream re-sends after a poll carries both cards.
#[tokio::test]
async fn the_live_stream_carries_both_cards() -> TestResult {
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("media", real_media()?)
        .show_fixture("ndns", real_ndns()?)
        .build()?;
    let fixture = fleet_of(fake).await?;
    let browser = fixture.login("viewer").await?;
    let response = fixture.get("/ui/sse/r/home/traffic", &browser).await?;
    let mut body = response.into_body().into_data_stream();
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(10))
        .ok_or("deadline overflow")?;
    let mut received = String::new();
    let live = loop {
        let Ok(chunk) = timeout_at(deadline, body.next()).await else {
            return Err(format!("no live region with both cards in {received}").into());
        };
        received.push_str(str::from_utf8(&chunk.ok_or("the stream ended")??)?);
        let region = received.split_once("event: live").map(|(_, region)| region);
        if let Some(found) = region
            .filter(|found| found.contains("host-1.example.invalid") && found.contains("volume-1"))
        {
            break found.to_owned();
        }
    };

    for title in [storage_title(), domain_title()] {
        assert!(
            live.contains(&format!(">{title}</h2>")),
            "{title} in {live}"
        );
    }
    Ok(())
}
