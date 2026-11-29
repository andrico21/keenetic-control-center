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
