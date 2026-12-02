//! Client, lease, ARP and static-lease reads against the real-shape KN-1811 5.1.10
//! fixtures, served verbatim by a replaying fake router.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

extern crate alloc;

use alloc::sync::Arc;
use core::{error::Error, net::SocketAddr, str::FromStr as _};
use std::{fs, path::PathBuf};

use kcc_catalog::Catalog;
use kcc_domain::{RouterCtx, clients, dhcp};
use kcc_rci::{
    OutboundPolicy, RciClient, RciClientOptions, RouterUrl, auth::Credentials,
    capabilities::RouterInfo,
};
use kcc_testkit::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, FakeRouterBuilder, Handle,
    model::{Firmware, Model, Profile},
    outbound::connect_manager,
};
use secrecy::SecretString;
use serde_json::{Value, json};

/// Integration-test result.
type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// One real-shape fixture by capture item name.
fn fixture(item: &str) -> TestResult<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kcc-testkit/fixtures/KN-1811/real-5.1.10")
        .join(format!("{item}.json"));
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

/// The fake's default account.
fn credentials() -> Credentials {
    Credentials::new(
        DEFAULT_LOGIN.to_owned(),
        SecretString::from(DEFAULT_PASSWORD.to_owned()),
    )
}

/// Serves `builder` and connects a client to it.
async fn serve(builder: FakeRouterBuilder) -> TestResult<(RouterUrl, Handle)> {
    let (address, handle) = builder
        .build()?
        .serve(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await?;
    Ok((RouterUrl::from_str(&format!("http://{address}"))?, handle))
}

/// A domain context reading the four fixtures verbatim; the catalog comes from a plain
/// KN-1811 5.1 fake.
async fn replay() -> TestResult<(RouterCtx, Handle)> {
    let loopback = OutboundPolicy::default().with_loopback(true);
    let profile = || Profile::new(Model::Kn1811, Firmware::V5_1);
    let (plain, detected) = serve(FakeRouter::builder(profile()?)).await?;
    let manager = connect_manager(plain.clone(), credentials(), &loopback).await?;
    let catalog = Catalog::for_router(&RouterInfo::detect(&manager, &plain).await?)?;
    detected.shutdown().await?;
    let rc = fixture("show-rc-ip-dhcp-host")?;
    let builder = FakeRouter::builder(profile()?)
        .replayed()
        .show_fixture("ip/hotspot", fixture("show-ip-hotspot")?)
        .show_fixture("ip/dhcp/bindings", fixture("show-ip-dhcp-bindings")?)
        .show_fixture("ip/arp", fixture("show-ip-arp")?)
        .rc_fixture("/ip", rc.get("ip").cloned().ok_or("rc root")?);
    let (origin, handle) = serve(builder).await?;
    let client = RciClient::connect_with(
        origin,
        credentials(),
        RciClientOptions::default().with_outbound(loopback),
    )
    .await?;
    Ok((RouterCtx::new(Arc::new(client), catalog), handle))
}

/// Todo 13: the real `{"host":[...]}` answer decodes into every host, with the interface
/// id of connected hosts, and an empty name falls back to the DHCP hostname.
#[tokio::test]
async fn real_hotspot_hosts_decode_with_interface_ids() -> TestResult {
    let (router, handle) = replay().await?;
    let listed = clients::read_clients(&router).await?;
    let macs: Vec<_> = listed
        .iter()
        .filter_map(|client| client.mac.as_deref())
        .collect();
    assert_eq!(
        macs,
        [
            "02:00:00:00:13:01",
            "02:00:00:00:13:02",
            "02:00:00:00:13:03"
        ]
    );
    let interfaces: Vec<_> = listed
        .iter()
        .map(|client| client.interface.as_deref())
        .collect();
    assert_eq!(interfaces, [Some("Bridge0"), Some("Bridge0"), None]);
    let [wired, wireless, offline] = listed.as_slice() else {
        return Err("three hosts".into());
    };
    assert_eq!(wired.interface_name.as_deref(), Some("Home"));
    assert_eq!(
        offline.interface_name, None,
        "an offline host has no interface"
    );
    assert_eq!(
        (wired.rx, wired.tx),
        (Some(12000), Some(8000)),
        "rxbytes and txbytes"
    );
    assert_eq!(wired.hostname.as_deref(), Some("host-1"));
    assert_eq!(
        (wired.active, offline.active),
        (Some(true), Some(false)),
        "active"
    );
    assert_eq!(
        wireless.name.as_deref(),
        Some("host-2"),
        "an empty name takes the host name"
    );
    assert_eq!(
        wired.extra.get("rxbytes"),
        None,
        "rxbytes is a field, not extra"
    );
    handle.shutdown().await?;
    Ok(())
}

/// Todo 13: the real `{"lease":[...]}` answer decodes, `infinity` included.
#[tokio::test]
async fn real_leases_decode_with_a_never_expiring_row() -> TestResult {
    let (router, handle) = replay().await?;
    let leases = dhcp::read_bindings(&router).await?;
    let expires: Vec<_> = leases.iter().map(|lease| lease.expires).collect();
    assert_eq!(expires, [Some(3600), None, Some(1800)]);
    let never: Vec<_> = leases.iter().map(|lease| lease.expires_never).collect();
    assert_eq!(never, [false, true, false], "infinity is never");
    let names: Vec<_> = leases.iter().map(|lease| lease.name.as_deref()).collect();
    assert_eq!(names, [Some("host-1"), None, Some("host-3")]);
    let hostnames: Vec<_> = leases
        .iter()
        .map(|lease| lease.hostname.as_deref())
        .collect();
    assert_eq!(hostnames, [Some("host-1"), Some("host-2"), Some("host-3")]);
    handle.shutdown().await?;
    Ok(())
}

/// Todo 13: the real ARP and static-lease answers decode.
#[tokio::test]
async fn real_arp_rows_and_static_leases_decode() -> TestResult {
    let (router, handle) = replay().await?;
    let neighbours = dhcp::read_neighbours(&router).await?;
    let addresses: Vec<_> = neighbours
        .iter()
        .map(|neighbour| neighbour.address.as_deref())
        .collect();
    assert_eq!(addresses, [Some("192.0.2.31"), Some("192.0.2.32")]);
    let names: Vec<_> = neighbours
        .iter()
        .map(|neighbour| neighbour.name.as_deref())
        .collect();
    assert_eq!(names, [Some("host-1"), Some("")]);
    let leases = dhcp::read_static_leases(&router).await?;
    let reserved: Vec<_> = leases
        .iter()
        .map(|lease| lease.address.as_deref())
        .collect();
    assert_eq!(
        reserved,
        [
            Some("192.0.2.31"),
            Some("192.0.2.33"),
            Some("198.51.100.31")
        ]
    );
    handle.shutdown().await?;
    Ok(())
}

/// Todo 13: the previous shape (a bare list, `interface` as text) still decodes, and an
/// `interface` of another kind is refused without its value.
#[test]
fn previous_hotspot_shape_decodes_and_refusals_carry_no_value() -> TestResult {
    let previous = clients::hotspot_rows(&json!([
        {"mac":"02:00:00:00:13:05","name":"host-5","interface":"Bridge0","rx":1_u64}
    ]))
    .map_err(|detail| detail.to_string())?;
    let interfaces: Vec<_> = previous
        .iter()
        .map(|client| (client.interface.as_deref(), client.rx))
        .collect();
    assert_eq!(interfaces, [(Some("Bridge0"), Some(1))]);
    let planted = "planted-interface-7";
    let refused = clients::hotspot_rows(&json!({"host":[{"interface":{"id":[planted]}}]}))
        .err()
        .ok_or("an id that is not text is refused")?;
    assert_eq!(refused.path, "$[0].interface");
    assert!(
        !format!("{refused} {refused:?}").contains(planted),
        "the detail carries no value"
    );
    Ok(())
}

/// Todo 35: the `ssdp` object of a host stays among the client's unmodelled members, and a
/// host whose `ssdp` is of any other kind never stops the table from reading.
#[test]
fn the_ssdp_member_is_kept_and_read_in_any_shape() -> TestResult {
    let listed =
        clients::hotspot_rows(&fixture("show-ip-hotspot")?).map_err(|detail| detail.to_string())?;
    let announced = listed
        .iter()
        .find_map(|client| client.extra.get("ssdp"))
        .ok_or("a host with an ssdp member")?;
    assert_eq!(
        announced.get("name").and_then(Value::as_str),
        Some("device-1")
    );
    for odd in [
        json!("text-1"),
        json!(7_u32),
        json!([1_u32]),
        json!(null),
        json!({}),
    ] {
        let rows = json!({"host": [
            {"mac": "02:00:00:00:13:05", "name": "host-5", "ssdp": odd},
            {"mac": "02:00:00:00:13:06", "name": "host-6"}
        ]});
        let read = clients::hotspot_rows(&rows).map_err(|detail| detail.to_string())?;
        let names: Vec<_> = read.iter().map(|client| client.name.as_deref()).collect();
        assert_eq!(names, [Some("host-5"), Some("host-6")], "{odd}");
    }
    Ok(())
}
