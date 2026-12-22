//! The router of the WireGuard server suites: two bound servers, their peers and one unbound
//! WireGuard connection.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, TestResult};

/// The whole public key of peer `n`, built at run time.
pub(crate) fn key(n: u8) -> String {
    STANDARD.encode([n; 32])
}

/// The `show interface` rows of two bound servers and one unbound WireGuard connection.
///
/// The first server lists two peers. With `placed` an interface owns the address kcc reached the
/// router on, so the topology can say that no change here cuts kcc off.
fn interfaces(placed: bool) -> Value {
    let wireguard = |port: u16, peers: &[String]| {
        json!({
            "type": "Wireguard",
            "state": "up",
            "wireguard": {
                "listen-port": port,
                "peer": peers.iter().map(|peer| json!({"public-key": peer, "enabled": true})).collect::<Vec<_>>(),
            },
        })
    };
    let mut rows = json!({
        "Wireguard0": wireguard(51820, &[key(1), key(2)]),
        "Wireguard1": wireguard(51821, &[key(3)]),
        "Wireguard2": wireguard(51822, &[]),
    });
    if let Some(members) = rows.as_object_mut().filter(|_| placed) {
        drop(members.insert(
            "Bridge0".to_owned(),
            json!({"id": "Bridge0", "type": "Bridge", "link": "up", "state": "up",
                   "address": "127.0.0.1", "mask": "255.255.255.0"}),
        ));
    }
    rows
}

/// A router with servers `Wireguard0` (peer 1 routes all traffic, peer 2 only an address range)
/// and `Wireguard1`, and the unbound connection `Wireguard2`.
pub(crate) async fn router(firmware: Firmware, faults: FaultInjection) -> TestResult<Fixture> {
    placed_router(firmware, faults, true).await
}

/// [`router`], with kcc's own interface listed or not as `placed` says.
pub(crate) async fn placed_router(
    firmware: Firmware,
    faults: FaultInjection,
    placed: bool,
) -> TestResult<Fixture> {
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
        .show_fixture("interface", interfaces(placed))
        .rc_fixture(
            "/wireguard-server",
            json!({"interface": [{"interface": "Wireguard0"}, {"interface": "Wireguard1"}]}),
        )
        .faults(faults);
    let fixture = Fixture::spawn_builder(builder, None).await?;
    let lines = [
        "interface Wireguard0".to_owned(),
        "interface Wireguard0 wireguard listen-port 51820".to_owned(),
        format!("interface Wireguard0 wireguard peer {}", key(1)),
        format!(
            "interface Wireguard0 wireguard peer {} allow-ips 0.0.0.0 0.0.0.0",
            key(1)
        ),
        format!("interface Wireguard0 wireguard peer {}", key(2)),
        format!(
            "interface Wireguard0 wireguard peer {} allow-ips 192.0.2.0 255.255.255.0",
            key(2)
        ),
        "interface Wireguard1".to_owned(),
        "interface Wireguard1 wireguard listen-port 51821".to_owned(),
    ];
    for line in &lines {
        assert!(fixture.handle().configure(line), "{line}");
    }
    Ok(fixture)
}

/// The lines of `operation`, as sent.
pub(crate) fn lines(operation: &kcc_domain::ChangeOp) -> Vec<String> {
    operation
        .commands
        .iter()
        .filter_map(|command| command.expose_for_send().ok())
        .map(|line| (*line).clone())
        .collect()
}
