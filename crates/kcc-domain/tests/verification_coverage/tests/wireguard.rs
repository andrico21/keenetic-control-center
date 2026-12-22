//! Registry coverage of the WireGuard server writes.
//!
//! Each is planned on a router that lists the server and the peer, applied through its real
//! apply path, and refused by its read-back because the router acknowledges every line and keeps
//! nothing.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use kcc_app::workflow::WorkflowError;
use kcc_domain::vpn_servers::{
    self,
    wireguard::{PeerRouting, WireGuardServerChange},
};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
};
use serde_json::json;

use crate::support::{Fixture, TestResult};

/// Whether `op` is a WireGuard server write.
pub(super) fn covers(op: &str) -> bool {
    matches!(op, "wireguard_listen_port" | "wireguard_peer_routing")
}

/// Plans `op` on the router of `fixture` and applies it; the router keeps nothing, so the
/// read-back must fail.
async fn refused(fixture: &Fixture, op: &str) -> TestResult {
    let key = STANDARD.encode([67_u8; 32]);
    let change = match op {
        "wireguard_listen_port" => WireGuardServerChange::ListenPort {
            interface: "Wireguard67".to_owned(),
            port: 51_867,
        },
        "wireguard_peer_routing" => WireGuardServerChange::PeerRouting {
            interface: "Wireguard67".to_owned(),
            public_key: key,
            routing: PeerRouting::AllTraffic,
        },
        _ => return Err("uncovered WireGuard server operation".into()),
    };
    let plan = vpn_servers::plan_wireguard(fixture.context(), &change).await?;
    let request = vpn_servers::change_request(&plan)?;
    let mut changes = fixture.changes().await?;
    let outcome = changes.apply_cli(request).await;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "WireGuard server no-op escaped verification: {op}: {outcome:?}"
    );
    Ok(())
}

/// Exercises `op` through its real apply path on a router with the server `Wireguard67`.
pub(super) async fn write(firmware: Firmware, op: &str) -> TestResult {
    let key = STANDARD.encode([67_u8; 32]);
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
        .show_fixture(
            "interface",
            json!({"Wireguard67": {"type": "Wireguard", "wireguard": {
                "listen-port": 51_820_u16,
                "peer": [{"public-key": key, "enabled": true}],
            }}}),
        )
        .rc_fixture(
            "/wireguard-server",
            json!({"interface": [{"interface": "Wireguard67"}]}),
        )
        .faults(FaultInjection::default().silent_noop_path("parse"));
    let fixture = Fixture::spawn_builder(builder, None).await?;
    for line in [
        "interface Wireguard67".to_owned(),
        "interface Wireguard67 wireguard listen-port 51820".to_owned(),
        format!("interface Wireguard67 wireguard peer {key}"),
    ] {
        assert!(fixture.handle().configure(&line), "{line}");
    }
    let outcome = refused(&fixture, op).await;
    fixture.shutdown().await?;
    outcome
}
