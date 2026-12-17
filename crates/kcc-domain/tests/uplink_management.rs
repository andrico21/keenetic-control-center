//! A station that may carry kcc's own connection to the router is a management change, as the
//! interface domain classifies the same line, and the verdict fails closed.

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

use kcc_catalog::Risk;
use kcc_domain::{
    interfaces,
    wifi::uplink::{self, WpsDirection},
};
use kcc_testkit::{
    FakeRouter,
    model::{Firmware, Model, Profile},
    vlan_ports,
};
use serde_json::json;

use crate::{
    support::{Fixture, TestResult},
    uplink_support::{OTHER, STATION, wpa2},
};

/// The risk of connecting `station`, which must hold no connection.
async fn connect_risk(fixture: &Fixture, station: &str) -> TestResult<Risk> {
    let mut spec = wpa2(station)?;
    spec.station = station.parse()?;
    Ok(uplink::plan_connect(fixture.context(), &spec).await?.risk)
}

/// The risks of forgetting the connection of `station` and of a WPS exchange on it, which
/// must hold a connection.
async fn held_risks(fixture: &Fixture, station: &str) -> TestResult<[Risk; 2]> {
    let forget = uplink::plan_forget(fixture.context(), station).await?.risk;
    let wps = uplink::plan_wps(fixture.context(), station, WpsDirection::Receive)
        .await?
        .risk;
    Ok([forget, wps])
}

/// A station that owns the address kcc reaches the router on is a management change, and one
/// beside it is a write; the verdict is the interface domain's for the same line.
#[tokio::test]
async fn a_station_that_carries_kcc_is_a_management_change() -> TestResult {
    let owner = json!({
        STATION: {"id": STATION, "interface-name": STATION, "type": "WifiStation", "link": "up",
                  "state": "up", "address": "127.0.0.1", "mask": "255.255.255.0"},
        OTHER: {"id": OTHER, "interface-name": OTHER, "type": "WifiStation", "link": "up",
                "state": "up", "address": "192.0.2.9", "mask": "255.255.255.0"}
    });
    let fixture = Fixture::spawn_with_show(Firmware::V5_1, [("interface", owner)]).await?;
    let connecting = [
        connect_risk(&fixture, STATION).await?,
        connect_risk(&fixture, OTHER).await?,
    ];
    for station in [STATION, OTHER] {
        assert!(
            fixture
                .handle()
                .configure(&format!("interface {station} ssid ssid-5"))
        );
    }
    let carrying = held_risks(&fixture, STATION).await?;
    let beside = held_risks(&fixture, OTHER).await?;
    let down = interfaces::plan_down(
        fixture.context(),
        &STATION.parse()?,
        interfaces::detect_management(fixture.context(), &STATION.parse()?).await?,
    )?;
    fixture.shutdown().await?;

    assert_eq!(connecting, [Risk::Management, Risk::Write]);
    assert_eq!(carrying, [Risk::Management; 2]);
    assert_eq!(beside, [Risk::Write; 2]);
    assert_eq!(down.risk, Risk::Management, "the interface domain agrees");
    Ok(())
}

/// A router whose own connection cannot be placed fails closed.
#[tokio::test]
async fn a_router_that_cannot_place_its_own_connection_fails_closed() -> TestResult {
    let unreached = Fixture::spawn_unreached(Firmware::V5_1).await?;
    let connecting = connect_risk(&unreached, STATION).await?;
    assert!(
        unreached
            .handle()
            .configure(&format!("interface {STATION} ssid ssid-5"))
    );
    let verdicts = held_risks(&unreached, STATION).await?;
    unreached.shutdown().await?;
    assert_eq!(connecting, Risk::Management);
    assert_eq!(verdicts, [Risk::Management; 2]);
    Ok(())
}

/// A station beside a number-keyed, VLAN-only topology is no management change, and one the
/// bridge that carries kcc includes is.
///
/// The router keys its ports by number and its bridge includes VLAN interfaces, never a port.
#[tokio::test]
async fn a_station_beside_a_number_keyed_vlan_only_topology_follows_the_bridge() -> TestResult {
    let mut listing = vlan_ports::listing();
    let rows = listing.as_object_mut().ok_or("a listing")?;
    drop(rows.insert(
        STATION.to_owned(),
        json!({"id": STATION, "interface-name": STATION, "type": "WifiStation",
               "link": "down", "state": "down"}),
    ));
    let builder = FakeRouter::builder(Profile::new(Model::Kn3810, Firmware::V5_1)?)
        .show_fixture("interface", listing)
        .faults(vlan_ports::faults());
    let fixture = Fixture::spawn_builder(builder, None).await?;
    let handle = fixture.handle();

    let connecting = connect_risk(&fixture, STATION).await?;
    assert!(handle.configure(&format!("interface {STATION} ssid ssid-5")));
    let beside = held_risks(&fixture, STATION).await?;
    assert!(handle.configure(&format!("no interface {STATION} ssid")));
    assert!(handle.configure(&format!("interface Bridge0 include {STATION}")));
    let bridged = connect_risk(&fixture, STATION).await?;
    assert!(handle.configure(&format!("interface {STATION} ssid ssid-5")));
    let included = held_risks(&fixture, STATION).await?;
    fixture.shutdown().await?;

    assert_eq!((connecting, beside), (Risk::Write, [Risk::Write; 2]));
    assert_eq!(
        (bridged, included),
        (Risk::Management, [Risk::Management; 2])
    );
    Ok(())
}
