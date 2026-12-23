//! The connection types on the internet page: listed, made on demand and kept up in one dialog,
//! and the connect time set, refused out of range and reset in the other.

use axum::http::StatusCode;
use kcc_i18n::keys;
use kcc_testkit::{FakeRouter, model::Profile};

use super::internet::PAGE;
use crate::support::{
    outcome::TestResult,
    page::{en, form, text},
    web::Fixture,
};

/// The dialog of the connection type of `PPPoE0`.
const TYPE: &str = "/ui/r/home/internet/on-demand?name=PPPoE0";

/// The dialog of the connect time of `PPPoE0`.
const TIME: &str = "/ui/r/home/internet/on-demand-timeout?name=PPPoE0";

/// The fake with the connection `PPPoE0`, which has a priority.
async fn fixture() -> TestResult<Fixture> {
    let fixture = Fixture::with_router(
        FakeRouter::builder(Profile::default())
            .reached_directly()
            .build()?,
    )
    .await?;
    for line in [
        "interface PPPoE0 authentication password planted-password",
        "interface PPPoE0 ip global 700",
    ] {
        assert!(fixture.handle().configure(line));
    }
    Ok(fixture)
}

/// The connections are listed to every role, the changes are offered only to a role that may
/// make them, and the type is switched both ways.
#[tokio::test]
async fn the_type_is_listed_and_switched() -> TestResult {
    let fixture = fixture().await?;
    let viewer = fixture.login("viewer").await?;
    let operator = fixture.login("operator").await?;
    let hidden = text(fixture.get(PAGE, &viewer).await?).await?;
    let offered = text(fixture.get(PAGE, &operator).await?).await?;
    assert!(hidden.contains(&en(keys::WEB_INTERNET_ON_DEMAND_TITLE)));
    assert!(!hidden.contains("internet/on-demand"), "viewer: no change");
    assert!(offered.contains("/ui/r/home/internet/on-demand?name=PPPoE0"));

    for (chosen, on) in [("demand", true), ("always", false)] {
        let applied = fixture
            .post(TYPE, &operator, &form(&[("type", chosen)]))
            .await?;
        assert_eq!(applied.status(), StatusCode::OK, "{chosen}");
        assert_eq!(
            fixture
                .handle()
                .running_config_text()
                .contains("standby enable"),
            on,
            "{chosen}"
        );
    }
    Ok(())
}

/// The time is refused out of range with its rule, set, shown, and reset by a blank value.
#[tokio::test]
async fn the_connect_time_is_set_and_reset() -> TestResult {
    let fixture = fixture().await?;
    let operator = fixture.login("operator").await?;

    for bad in ["9", "3601", "x"] {
        let refused = fixture
            .post(TIME, &operator, &form(&[("seconds", bad)]))
            .await?;
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
        assert!(
            text(refused)
                .await?
                .contains(&en(keys::WEB_INTERNET_ON_DEMAND_TIME_ERROR))
        );
    }
    assert!(!fixture.handle().running_config_text().contains("standby"));

    let applied = fixture
        .post(TIME, &operator, &form(&[("seconds", "30")]))
        .await?;
    assert_eq!(applied.status(), StatusCode::OK);
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("standby timeout 30")
    );
    let shown = text(fixture.get(TIME, &operator).await?).await?;
    assert!(shown.contains("value=\"30\""), "{shown}");

    let cleared = fixture
        .post(TIME, &operator, &form(&[("seconds", "")]))
        .await?;
    assert_eq!(cleared.status(), StatusCode::OK);
    assert!(!fixture.handle().running_config_text().contains("standby"));
    Ok(())
}
