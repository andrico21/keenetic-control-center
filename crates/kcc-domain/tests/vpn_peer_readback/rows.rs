//! The rows the router lists for a peer decide its read-back, whatever the running-configuration
//! text says.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use kcc_app::workflow::WorkflowError;
use kcc_domain::vpn_clients::{self, VpnClientChange};
use kcc_testkit::{FaultInjection, model::Firmware};
use serde_json::{Value, json};

use super::{FIRST, TUNNEL, key, removal, running_text};
use crate::support::{Fixture, TestResult};

/// Todo 37: a keepalive and an endpoint are read back from the row in either spelling the router
/// may use, and only for the peer the key names.
///
/// The interval is a number or its text, and an IPv6 endpoint is `[address]:port` or
/// `address:port`; a row of another peer, or another value, does not show the change.
#[tokio::test]
async fn a_keepalive_and_an_endpoint_are_read_back_in_either_spelling() -> TestResult {
    let other = STANDARD.encode([6_u8; 32]);
    let changes = [
        VpnClientChange::WireGuardKeepalive {
            name: TUNNEL.to_owned(),
            public_key: key(),
            seconds: 30,
        },
        VpnClientChange::WireGuardEndpoint {
            name: TUNNEL.to_owned(),
            public_key: key(),
            address: "2001:db8::1".to_owned(),
            port: 51820,
        },
    ];
    let row = |interval: Value, address: &str, owner: &str| {
        json!([{"key": owner, "keepalive-interval": {"interval": interval},
            "endpoint": {"address": address}}])
    };
    for (served, expected) in [
        (
            row(json!(30_u8), "[2001:db8::1]:51820", &key()),
            [true, true],
        ),
        (row(json!("30"), "2001:db8::1:51820", &key()), [true, true]),
        (
            row(json!(31_u8), "[2001:db8::1]:51820", &key()),
            [false, true],
        ),
        (
            row(json!(30_u8), "[2001:db8::2]:51820", &key()),
            [true, false],
        ),
        (
            row(json!(30_u8), "[2001:db8::1]:51820", &other),
            [false, false],
        ),
    ] {
        let faults = FaultInjection::default().rc_override(
            format!("/interface/{TUNNEL}/wireguard/peer"),
            served.clone(),
        );
        let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
        for line in [
            format!("interface {TUNNEL}"),
            format!("interface {TUNNEL} wireguard peer {}", key()),
        ] {
            assert!(fixture.handle().configure(&line), "{line}");
        }
        let mut outcomes = Vec::new();
        for change in &changes {
            let plan = vpn_clients::plan_change(fixture.context(), change).await?;
            let mut applying = fixture.changes().await?;
            let outcome = applying
                .apply_cli(vpn_clients::change_request(&plan)?)
                .await;
            outcomes.push(outcome.is_ok());
            drop(applying);
        }
        assert_eq!(outcomes, expected, "{served}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 37: a peer that the rows do not list is not created, whatever the running-configuration
/// text says.
#[tokio::test]
async fn a_peer_the_rows_do_not_list_is_not_done_whatever_the_text_says() -> TestResult {
    let faults = FaultInjection::default()
        .config_answers_text("running-config.txt", running_text())
        .rc_override(format!("/interface/{TUNNEL}/wireguard/peer"), json!([]));
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
    assert!(fixture.handle().configure(&format!("interface {TUNNEL}")));
    let mut changes = fixture.changes().await?;
    let plan = vpn_clients::plan_change(
        fixture.context(),
        &VpnClientChange::WireGuardPeer {
            name: TUNNEL.to_owned(),
            public_key: key(),
        },
    )
    .await?;

    let outcome = changes.apply_cli(vpn_clients::change_request(&plan)?).await;

    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 37: a removal is not done when the router lists no row for the peer at all, though no
/// row then holds the address.
#[tokio::test]
async fn a_removal_is_not_done_when_the_router_lists_no_row_for_the_peer() -> TestResult {
    let faults = FaultInjection::default()
        .rc_override(format!("/interface/{TUNNEL}/wireguard/peer"), json!([]));
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
    for line in [
        format!("interface {TUNNEL}"),
        format!("interface {TUNNEL} wireguard peer {}", key()),
        format!(
            "interface {TUNNEL} wireguard peer {} allow-ips {} {}",
            key(),
            FIRST.0,
            FIRST.1
        ),
    ] {
        assert!(fixture.handle().configure(&line), "{line}");
    }
    let mut changes = fixture.changes().await?;
    let plan = vpn_clients::plan_change(fixture.context(), &removal(FIRST)).await?;

    let outcome = changes.apply_cli(vpn_clients::change_request(&plan)?).await;

    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 37: the row is the one of the peer's key: an address that another peer holds neither
/// shows this peer's addition nor stops this peer's removal.
#[tokio::test]
async fn an_address_another_peer_holds_is_not_this_peers_change() -> TestResult {
    let other = STANDARD.encode([6_u8; 32]);
    let held = json!([{"key": other, "allow-ips": [{"address": FIRST.0, "mask": FIRST.1}]},
        {"key": key()}]);
    let faults =
        FaultInjection::default().rc_override(format!("/interface/{TUNNEL}/wireguard/peer"), held);
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
    for line in [
        format!("interface {TUNNEL}"),
        format!("interface {TUNNEL} wireguard peer {}", key()),
    ] {
        assert!(fixture.handle().configure(&line), "{line}");
    }
    let addition = VpnClientChange::WireGuardAllowedIp {
        name: TUNNEL.to_owned(),
        public_key: key(),
        address: FIRST.0.to_owned(),
        mask: FIRST.1.to_owned(),
    };
    let mut outcomes = Vec::new();
    for change in [addition, removal(FIRST)] {
        let plan = vpn_clients::plan_change(fixture.context(), &change).await?;
        let mut changes = fixture.changes().await?;
        let outcome = changes.apply_cli(vpn_clients::change_request(&plan)?).await;
        outcomes.push(outcome.is_ok());
        drop(changes);
    }

    assert_eq!(
        outcomes,
        [false, true],
        "the addition is not shown, the removal is"
    );
    fixture.shutdown().await?;
    Ok(())
}
