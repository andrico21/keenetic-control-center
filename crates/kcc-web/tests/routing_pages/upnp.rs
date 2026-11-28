//! The UPnP view on the answer a real router gives when nothing is redirected.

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
        .show_fixture("upnp/redirect", serde_json::from_str(UPNP)?)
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
