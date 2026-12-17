//! Forgetting a connection and the WPS exchange: only a station the router lists under the
//! exact spelling, read back exactly, and a management change where the station may carry
//! kcc's own connection.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;
#[path = "uplink_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod uplink_support;

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    wifi::uplink::{self, WpsDirection},
};
use kcc_testkit::{FaultInjection, model::Firmware};
use serde_json::json;

use crate::{
    support::{Fixture, PROFILES, TestResult},
    uplink_support::{
        OTHER, STATION, apply, complete, connect, holds, lines_received, listed, row,
    },
};

/// A connected station is forgotten, down first, and its read-back passes.
#[tokio::test]
async fn a_connection_is_forgotten_and_the_read_back_passes() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let connected = connect(&fixture, &complete(STATION)?).await?;
        assert!(connected.is_ok(), "{firmware:?}: {connected:?}");

        let plan = uplink::plan_forget(fixture.context(), STATION).await?;
        let outcome = apply(&fixture, &plan, STATION).await?;
        let made = row(&fixture, STATION).await?;
        let sent = lines_received(&fixture);
        let bridge = holds(&fixture, "interface Bridge0")?;
        fixture.shutdown().await?;

        assert_eq!(plan.permission, Permission::Write);
        assert!(plan.risk <= Risk::Management, "{:?}", plan.risk);
        assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        assert!(!made.is_configured(), "{firmware:?}: {made:?}");
        assert!(bridge, "{firmware:?}");
        let removed: Vec<_> = sent
            .iter()
            .filter(|line| line.starts_with("no interface"))
            .map(String::as_str)
            .collect();
        assert_eq!(
            removed,
            [
                "no interface WifiMaster0/WifiStation0 up",
                "no interface WifiMaster0/WifiStation0 ssid",
                "no interface WifiMaster0/WifiStation0 encryption wpa2",
                "no interface WifiMaster0/WifiStation0 description",
            ],
            "{firmware:?}: down first, the password line beside them"
        );
        let secret_lines = sent
            .iter()
            .filter(|line| line.as_str() == "<secret-bearing line>")
            .count();
        assert_eq!(
            secret_lines, 2,
            "{firmware:?}: the password of the build and of the removal"
        );
    }
    Ok(())
}

/// The only configured station is forgotten whatever the router answers for the parent node
/// afterwards, and the station beside it is untouched.
#[tokio::test]
async fn the_only_connection_is_forgotten_and_takes_no_neighbour() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("interface {STATION} ssid ssid-5"))
    );
    assert!(
        fixture
            .handle()
            .configure(&format!("interface {OTHER} security-level public"))
    );

    let plan = uplink::plan_forget(fixture.context(), STATION).await?;
    let outcome = apply(&fixture, &plan, STATION).await?;
    let made = row(&fixture, STATION).await?;
    let neighbour = holds(
        &fixture,
        &format!("interface {OTHER} security-level public"),
    )?;
    fixture.shutdown().await?;

    assert!(outcome.is_ok(), "{outcome:?}");
    assert!(!made.is_configured(), "{made:?}");
    assert!(neighbour);
    Ok(())
}

/// A station the router does not list in exactly that spelling, or one that holds no
/// connection, sends nothing.
#[tokio::test]
async fn a_station_that_is_not_listed_exactly_or_holds_nothing_is_refused() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("interface {STATION} ssid ssid-5"))
    );
    let before = lines_received(&fixture);
    for typed in [
        "wifimaster0/wifistation0",
        "WifiStation0",
        "0",
        "Bridge0",
        OTHER,
    ] {
        let forget = uplink::plan_forget(fixture.context(), typed).await;
        assert!(
            matches!(forget, Err(DomainError::ItemAbsent)),
            "{typed}: {forget:?}"
        );
    }
    let wps = uplink::plan_wps(
        fixture.context(),
        "wifimaster0/wifistation0",
        WpsDirection::Receive,
    )
    .await;
    let sent = lines_received(&fixture);
    fixture.shutdown().await?;

    assert!(matches!(wps, Err(DomainError::ItemAbsent)), "{wps:?}");
    assert_eq!(sent, before);
    Ok(())
}

/// A router that acknowledges the removal and keeps the connection fails the read-back, with a
/// connected station beside the one that is forgotten.
#[tokio::test]
async fn a_removal_the_router_acknowledges_and_does_not_do_fails_the_read_back() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let connected = connect(&fixture, &complete(STATION)?).await?;
    assert!(connected.is_ok(), "{connected:?}");
    assert!(
        fixture
            .handle()
            .configure(&format!("interface {OTHER} ssid ssid-9"))
    );
    let plan = uplink::plan_forget(fixture.context(), STATION).await?;
    fixture.shutdown().await?;

    let faults = FaultInjection::default().silent_noop_path("parse");
    let blind = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
    for line in [
        format!("interface {STATION} ssid ssid-5"),
        format!("interface {STATION} up"),
        format!("interface {OTHER} ssid ssid-9"),
    ] {
        assert!(blind.handle().configure(&line));
    }
    let outcome = apply(&blind, &plan, STATION).await?;
    blind.shutdown().await?;

    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    Ok(())
}

/// A WPS exchange is one line, an action with no state to read back, and a write.
#[tokio::test]
async fn a_wps_exchange_is_one_line_sent_on_the_listed_station() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;

    let plan = uplink::plan_wps(fixture.context(), STATION, WpsDirection::Receive).await?;
    let outcome = apply(&fixture, &plan, STATION).await?;
    let sent = lines_received(&fixture);
    let status = uplink::wps_status(fixture.context(), STATION).await?;
    let absent = uplink::wps_status(fixture.context(), "wifimaster0/wifistation0").await;
    fixture.shutdown().await?;

    assert_eq!(plan.permission, Permission::Write);
    assert!(outcome.is_ok(), "{outcome:?}");
    assert_eq!(sent, [format!("interface {STATION} wps button receive")]);
    assert_eq!(status.status.as_deref(), Some("idle"));
    assert!(matches!(absent, Err(DomainError::ItemAbsent)), "{absent:?}");
    Ok(())
}

/// The configuration's `interface` node may be an empty object once the last connection is
/// gone: the stations read as holding none, and there is nothing left to forget.
#[tokio::test]
async fn an_emptied_interface_node_reads_as_no_connection_and_leaves_nothing_to_forget()
-> TestResult {
    let faults = FaultInjection::default().rc_override("/interface", json!({}));
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("interface {STATION} ssid ssid-5"))
    );

    let rows = listed(&fixture).await?;
    let forget = uplink::plan_forget(fixture.context(), STATION).await;
    fixture.shutdown().await?;

    assert!(
        !rows.is_empty() && rows.iter().all(|row| !row.is_configured()),
        "{rows:?}"
    );
    assert!(matches!(forget, Err(DomainError::ItemAbsent)), "{forget:?}");
    Ok(())
}
