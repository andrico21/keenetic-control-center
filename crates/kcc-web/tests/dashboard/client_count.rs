//! The dashboard's client count over the real KN-1811 5.1.10 hotspot answer.

use kcc_i18n::{bundle::tr, keys, locale::Locale};
use kcc_testkit::{FakeRouter, model::Profile};
use serde_json::Value;

use crate::support::{
    build::{Setup, Wiring},
    outcome::TestResult,
    page::text,
};

/// Todo 29: a real-shaped `{"host":[...]}` answer of three hosts shows 3 clients on the
/// router dashboard, not the one member of the envelope.
#[tokio::test]
async fn the_dashboard_counts_the_hosts_of_a_real_shaped_answer() -> TestResult {
    let hotspot: Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-hotspot.json"
    ))?;
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("ip/hotspot", hotspot)
        .build()?;
    let fixture = Setup {
        routers: vec![("home", fake)],
        wiring: Wiring::Fleet,
        ..Setup::default()
    }
    .build()
    .await?;
    let browser = fixture.login("viewer").await?;

    let page = text(fixture.get("/ui/r/home", &browser).await?).await?;

    let label = tr(Locale::En, keys::DOMAINS_CLIENTS, None);
    let row = format!("<dt>{label}</dt><dd>3</dd>");
    assert!(page.contains(&row), "{row} in {page}");
    Ok(())
}

/// The dashboard lists the clients per segment from the same hotspot answer: the captured
/// shape has two hosts on `Bridge0` (named by its description) and one with no interface,
/// which counts for no segment.
#[tokio::test]
async fn the_dashboard_counts_clients_per_segment() -> TestResult {
    let hotspot: Value = serde_json::from_str(include_str!(
        "../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-hotspot.json"
    ))?;
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("ip/hotspot", hotspot)
        .build()?;
    let fixture = Setup {
        routers: vec![("home", fake)],
        wiring: Wiring::Fleet,
        ..Setup::default()
    }
    .build()
    .await?;
    let browser = fixture.login("viewer").await?;

    let page = text(fixture.get("/ui/r/home", &browser).await?).await?;

    let title = tr(Locale::En, keys::WEB_DASHBOARD_SEGMENTS_TITLE, None);
    let (_, after_title) = page
        .split_once(&format!(">{title}<"))
        .ok_or_else(|| format!("no segment card in {page}"))?;
    let (card, _) = after_title
        .split_once("</section>")
        .ok_or("card is not closed")?;
    assert!(card.contains("Home segment"), "{card}");
    assert!(card.contains(">2<"), "two clients on the segment: {card}");
    assert_eq!(
        card.matches("<tr>").count(),
        2,
        "a header row and one segment: {card}"
    );
    Ok(())
}

/// A router whose hosts carry no interface shows no segment card at all.
#[tokio::test]
async fn no_segment_card_without_attached_clients() -> TestResult {
    let hotspot = serde_json::json!({"host": [{"hostname": "host-1", "mac": "02:00:00:00:00:01"}]});
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("ip/hotspot", hotspot)
        .build()?;
    let fixture = Setup {
        routers: vec![("home", fake)],
        wiring: Wiring::Fleet,
        ..Setup::default()
    }
    .build()
    .await?;
    let browser = fixture.login("viewer").await?;

    let page = text(fixture.get("/ui/r/home", &browser).await?).await?;

    let title = tr(Locale::En, keys::WEB_DASHBOARD_SEGMENTS_TITLE, None);
    assert!(!page.contains(&title), "{page}");
    Ok(())
}
