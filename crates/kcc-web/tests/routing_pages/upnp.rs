//! The UPnP view on the answers a real router gives: nothing redirected, and one entry.

use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, model::Profile};

use crate::support::{
    outcome::TestResult,
    page::{en, text},
    web::Fixture,
};

/// The real-shape `show upnp redirect` fixture.
const UPNP: &str =
    include_str!("../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-upnp-redirect.json");

/// Todo 18: the captured `{}` shows the view's empty state, not a read failure.
#[tokio::test]
async fn an_empty_upnp_answer_shows_the_empty_state() -> TestResult {
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("upnp/redirect", serde_json::json!({}))
        .reached_directly()
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    let viewer = fixture.login("viewer").await?;

    let page = text(fixture.get("/ui/r/home/firewall/upnp", &viewer).await?).await?;

    assert!(page.contains(&en(keys::WEB_FIREWALL_UPNP_EMPTY)), "{page}");
    for problem in [keys::WEB_KIT_UNREADABLE, keys::WEB_KIT_UNREACHABLE] {
        assert!(!page.contains(&en(problem)), "{page}");
    }
    Ok(())
}

/// Todo 23: the captured entry shows its public port, internal address and internal port.
#[tokio::test]
async fn the_captured_entry_shows_its_ports_and_address() -> TestResult {
    let fake = FakeRouter::builder(Profile::default())
        .show_fixture("upnp/redirect", serde_json::from_str(UPNP)?)
        .reached_directly()
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    let viewer = fixture.login("viewer").await?;

    let page = text(fixture.get("/ui/r/home/firewall/upnp", &viewer).await?).await?;

    for shown in ["40000", "192.0.2.40", "40001", "redirect-1"] {
        assert!(page.contains(shown), "{shown} in {page}");
    }
    assert!(!page.contains(&en(keys::WEB_FIREWALL_UPNP_EMPTY)), "{page}");
    for problem in [keys::WEB_KIT_UNREADABLE, keys::WEB_KIT_UNREACHABLE] {
        assert!(!page.contains(&en(problem)), "{page}");
    }
    Ok(())
}
