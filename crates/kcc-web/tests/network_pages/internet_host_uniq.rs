//! The Host-Uniq tag of a PPPoE connection on a router that reports KeeneticOS 5.2: shown in the
//! connection's settings, set and cleared in its own dialog.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, model::Profile};

use super::internet::PAGE;
use crate::support::{
    outcome::TestResult,
    page::{en, form, text},
    web::Fixture,
};

/// The dialog's address for the connection `PPPoE0`.
const DIALOG: &str = "/ui/r/home/internet/host-uniq?name=PPPoE0";

/// The fake as a router that reports 5.2.2 with the PPPoE connection `PPPoE0`.
async fn fixture() -> TestResult<Fixture> {
    let fixture = Fixture::with_router(
        FakeRouter::builder(Profile::default())
            .firmware("5.2.2", "5.02.C.2.0-1")
            .reached_directly()
            .build()?,
    )
    .await?;
    assert!(
        fixture
            .handle()
            .configure("interface PPPoE0 authentication password planted-password")
    );
    Ok(fixture)
}

/// The tag is offered in the settings of a PPPoE connection to a role that may change it, set in
/// its dialog, shown there, and cleared by a blank value.
#[tokio::test]
async fn the_tag_is_set_shown_and_cleared() -> TestResult {
    let fixture = fixture().await?;
    let viewer = fixture.login("viewer").await?;
    let operator = fixture.login("operator").await?;
    let settings = format!("{PAGE}/settings?name=PPPoE0");
    let hidden = text(fixture.get(&settings, &viewer).await?).await?;
    let offered = text(fixture.get(&settings, &operator).await?).await?;
    assert!(!hidden.contains("internet/host-uniq"), "viewer: no Edit");
    assert!(offered.contains("hx-get=\"/ui/r/home/internet/host-uniq?name=PPPoE0\""));

    let refused = fixture
        .post(DIALOG, &operator, &form(&[("value", "0a1")]))
        .await?;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        text(refused)
            .await?
            .contains(&en(keys::WEB_INTERNET_HOST_UNIQ_ERROR))
    );
    assert!(!fixture.handle().running_config_text().contains("host-uniq"));

    let applied = fixture
        .post(DIALOG, &operator, &form(&[("value", "0A1B")]))
        .await?;
    assert_eq!(applied.status(), StatusCode::OK);
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("pppoe host-uniq 0a1b")
    );
    let shown = text(fixture.get(DIALOG, &operator).await?).await?;
    assert!(shown.contains("value=\"0a1b\""), "{shown}");

    let cleared = fixture
        .post(DIALOG, &operator, &form(&[("value", "")]))
        .await?;
    assert_eq!(cleared.status(), StatusCode::OK);
    assert!(!fixture.handle().running_config_text().contains("host-uniq"));
    Ok(())
}
