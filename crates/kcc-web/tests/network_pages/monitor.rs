//! The Wi-Fi monitor and the clients' traffic pages: read only, drawn from the domain's bounded
//! series, with an empty state for a model that lacks a chart and no echo of a hostile query.

use axum::http::StatusCode;
use kcc_i18n::{keys, locale::Locale};
use kcc_testkit::{
    FakeRouter,
    model::{Model, Profile},
};

use crate::support::{
    outcome::TestResult,
    page::{said, text},
    web::Fixture,
};

/// A fixture whose router is a model that has the `rrd` reads.
async fn with_series() -> TestResult<Fixture> {
    Fixture::with_router(
        FakeRouter::builder(Profile::latest(Model::Kn3810))
            .reached_directly()
            .build()?,
    )
    .await
}

#[tokio::test]
async fn the_wifi_monitor_draws_the_utilization_of_the_first_radio() -> TestResult {
    let fixture = with_series().await?;
    let viewer = fixture.login("viewer").await?;

    let response = fixture.get("/ui/r/home/wifi/monitor", &viewer).await?;

    assert_eq!(response.status(), StatusCode::OK);
    let page = text(response).await?;
    assert!(page.contains("<polyline"), "{page}");
    assert!(page.contains("WifiMaster0") && page.contains("WifiMaster1"));
    assert!(page.contains(&said(Locale::En, keys::WEB_WIFI_MONITOR_UTILIZATION)));
    Ok(())
}

#[tokio::test]
async fn the_spectrum_asks_for_a_channel_and_then_draws_it() -> TestResult {
    let fixture = with_series().await?;
    let viewer = fixture.login("viewer").await?;

    let asking = text(
        fixture
            .get(
                "/ui/r/home/wifi/monitor?radio=WifiMaster1&view=spectrum",
                &viewer,
            )
            .await?,
    )
    .await?;
    let drawn = text(
        fixture
            .get(
                "/ui/r/home/wifi/monitor?radio=WifiMaster1&view=spectrum&channel=36&attribute=dfs",
                &viewer,
            )
            .await?,
    )
    .await?;

    assert!(asking.contains(&said(Locale::En, keys::WEB_WIFI_MONITOR_PICK_CHANNEL)));
    assert!(!asking.contains("<polyline"));
    assert!(drawn.contains("<polyline"), "{drawn}");
    Ok(())
}

#[tokio::test]
async fn the_channels_view_lists_the_channels_with_a_link_to_each_spectrum() -> TestResult {
    let fixture = with_series().await?;
    let viewer = fixture.login("viewer").await?;

    let page = text(
        fixture
            .get(
                "/ui/r/home/wifi/monitor?radio=WifiMaster1&view=channels",
                &viewer,
            )
            .await?,
    )
    .await?;

    assert!(page.contains("channel=56"), "{page}");
    assert!(page.contains("view=spectrum"));
    Ok(())
}

#[tokio::test]
async fn a_model_without_the_chart_says_so_instead_of_failing() -> TestResult {
    let fixture = Fixture::new().await?;
    let viewer = fixture.login("viewer").await?;

    let response = fixture.get("/ui/r/home/wifi/monitor", &viewer).await?;

    assert_eq!(response.status(), StatusCode::OK);
    let page = text(response).await?;
    assert!(page.contains(&said(Locale::En, keys::WEB_MONITOR_UNAVAILABLE)));
    assert!(!page.contains("<polyline"));
    Ok(())
}

#[tokio::test]
async fn a_hostile_radio_or_attribute_is_never_echoed_or_sent() -> TestResult {
    let fixture = with_series().await?;
    let viewer = fixture.login("viewer").await?;

    let radio = text(
        fixture
            .get(
                "/ui/r/home/wifi/monitor?radio=%22%3E%3Cscript%3Ealert(1)%3C/script%3E",
                &viewer,
            )
            .await?,
    )
    .await?;
    let attribute = text(
        fixture
            .get(
                "/ui/r/home/wifi/monitor?attribute=load%22%3E%3Cimg%20src%3Dx%3E",
                &viewer,
            )
            .await?,
    )
    .await?;

    for page in [radio, attribute] {
        assert!(
            !page.contains("<script>alert") && !page.contains("<img src=x>"),
            "{page}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn the_traffic_page_ranks_the_clients_and_draws_the_chosen_one() -> TestResult {
    let fixture = with_series().await?;
    let viewer = fixture.login("viewer").await?;

    let ranking = text(fixture.get("/ui/r/home/clients/traffic", &viewer).await?).await?;
    let chosen = text(
        fixture
            .get(
                "/ui/r/home/clients/traffic?attribute=rxspeed&mac=02:00:00:00:10:03",
                &viewer,
            )
            .await?,
    )
    .await?;

    assert!(
        ranking.contains("02:00:00:00:10:06") && ranking.contains("host-6"),
        "{ranking}"
    );
    assert!(!ranking.contains("<polyline"));
    assert!(chosen.contains("<polyline"), "{chosen}");
    Ok(())
}

#[tokio::test]
async fn the_traffic_page_says_so_for_a_client_the_router_does_not_list() -> TestResult {
    let fixture = with_series().await?;
    let viewer = fixture.login("viewer").await?;

    let page = text(
        fixture
            .get("/ui/r/home/clients/traffic?mac=02:00:00:00:99:99", &viewer)
            .await?,
    )
    .await?;

    assert!(page.contains(&said(Locale::En, keys::WEB_CLIENTS_TRAFFIC_UNKNOWN)));
    assert!(!page.contains("<polyline"));
    Ok(())
}

#[tokio::test]
async fn a_radio_the_router_does_not_list_falls_back_to_the_first_one() -> TestResult {
    let fixture = with_series().await?;
    let viewer = fixture.login("viewer").await?;

    let response = fixture
        .get("/ui/r/home/wifi/monitor?radio=WifiMaster9", &viewer)
        .await?;

    assert_eq!(response.status(), StatusCode::OK);
    let page = text(response).await?;
    assert!(page.contains("<polyline"), "{page}");
    Ok(())
}
