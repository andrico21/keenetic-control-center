//! Whether the running configuration is saved: decided by the two configuration files, as a
//! real router's `show last-change` does not say.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "integration-test assertions and fixtures define the contract"
)]

use core::error::Error;

use kcc_app::saved_state::{self, SavedState};
use kcc_testkit::{FaultInjection, saved_config};
use serde_json::json;

use super::Fixture;

type TestResult = Result<(), Box<dyn Error>>;

/// Requests for either configuration file the router has seen.
fn downloads(fixture: &Fixture) -> usize {
    fixture
        .handle
        .request_log()
        .iter()
        .filter(|record| record.path().starts_with("/ci/"))
        .count()
}

#[tokio::test]
async fn the_state_is_what_the_two_configurations_say() -> TestResult {
    let fixture = Fixture::spawn(FaultInjection::default()).await?;
    let client = fixture.registry.client("router").await?;
    assert_eq!(saved_state::read(&client).await, SavedState::Saved);
    drop(
        client
            .parse("interface Bridge0 description changed")
            .await?,
    );
    assert_eq!(saved_state::read(&client).await, SavedState::Unsaved);
    drop(client.parse("system configuration save").await?);
    assert_eq!(saved_state::read(&client).await, SavedState::Saved);
    fixture.shutdown().await
}

#[tokio::test]
async fn a_header_that_differs_is_not_an_unsaved_change() -> TestResult {
    let other = saved_config::real_shape(
        &saved_config::header("Another model", "9.9"),
        "system\n description one\n!\n",
    );
    let running = saved_config::real_shape(
        &saved_config::header("KN-1811", "5.1.10"),
        "system\n description one\n!\n",
    );
    let fixture = Fixture::spawn(
        FaultInjection::default()
            .config_answers_text("running-config.txt", running)
            .config_answers_text("startup-config.txt", other),
    )
    .await?;
    let client = fixture.registry.client("router").await?;
    assert_eq!(saved_state::read(&client).await, SavedState::Saved);
    fixture.shutdown().await
}

#[tokio::test]
async fn a_configuration_that_cannot_be_read_leaves_the_state_unknown() -> TestResult {
    let fixture = Fixture::spawn(
        FaultInjection::default().fail_read_matching("startup-config.txt", usize::MAX),
    )
    .await?;
    let client = fixture.registry.client("router").await?;
    assert_eq!(saved_state::read(&client).await, SavedState::Unknown);
    fixture.shutdown().await
}

#[tokio::test]
async fn an_unchanged_last_change_downloads_nothing_until_it_is_forgotten() -> TestResult {
    let fixture = Fixture::spawn(FaultInjection::default()).await?;
    let client = fixture.registry.client("router").await?;
    let states = fixture.registry.saved_states();
    let marker = json!({"checksum": "a", "date": "today"});
    assert_eq!(
        states.check("router", &client, &marker).await,
        SavedState::Saved
    );
    drop(
        client
            .parse("interface Bridge0 description changed")
            .await?,
    );
    let before = downloads(&fixture);
    assert_eq!(
        states.check("router", &client, &marker).await,
        SavedState::Saved
    );
    assert_eq!(downloads(&fixture), before, "cached by the marker");
    let moved = json!({"checksum": "b", "date": "today"});
    assert_eq!(
        states.check("router", &client, &moved).await,
        SavedState::Unsaved
    );
    states.forget("router");
    drop(client.parse("system configuration save").await?);
    assert_eq!(
        states.check("router", &client, &moved).await,
        SavedState::Saved
    );
    fixture.shutdown().await
}

#[tokio::test]
async fn a_save_through_kcc_drops_the_cached_state() -> TestResult {
    let fixture = Fixture::spawn(FaultInjection::default()).await?;
    let client = fixture.registry.client("router").await?;
    let states = fixture.registry.saved_states();
    let marker = json!({"checksum": "same", "date": "same"});
    drop(
        client
            .parse("interface Bridge0 description changed")
            .await?,
    );
    assert_eq!(
        states.check("router", &client, &marker).await,
        SavedState::Unsaved
    );
    fixture.begin().await?.save().await?;
    assert_eq!(
        states.check("router", &client, &marker).await,
        SavedState::Saved
    );
    fixture.shutdown().await
}
