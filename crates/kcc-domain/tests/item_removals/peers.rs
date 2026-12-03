//! WireGuard peers.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    vpn_clients::{self, VpnClientChange},
};
use kcc_testkit::FaultInjection;

use super::{listed, removals};
use crate::support::{Fixture, PROFILES, TestResult};

/// A WireGuard key made at run time from `byte`.
fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

/// A connection `Wireguard7` with the two peers, each with an endpoint.
fn connection(fixture: &Fixture) {
    assert!(
        fixture.handle().configure("interface Wireguard7"),
        "the connection is configured"
    );
    for key in [key(1), key(2)] {
        for line in [
            format!("interface Wireguard7 wireguard peer {key}"),
            format!("interface Wireguard7 wireguard peer {key} endpoint 198.51.100.30 51820"),
        ] {
            assert!(fixture.handle().configure(&line), "{line}");
        }
    }
}

/// Todo 36: a peer is removed by the one line naming its key, with its endpoint; the other
/// peer stays, and the read-back finds no row with the key.
#[tokio::test]
async fn a_peer_is_removed_by_its_key_and_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        connection(&fixture);
        let mut changes = fixture.changes().await?;

        let plan = vpn_clients::plan_change(
            fixture.context(),
            &VpnClientChange::RemoveWireGuardPeer {
                name: "Wireguard7".to_owned(),
                public_key: key(1),
            },
        )
        .await?;
        assert_eq!(plan.risk, Risk::Write, "a peer is removed under Write");
        drop(
            changes
                .apply_cli(vpn_clients::change_request(&plan)?)
                .await?,
        );

        assert_eq!(
            removals(&fixture),
            [format!("no interface Wireguard7 wireguard peer {}", key(1))],
            "{firmware:?}"
        );
        let running = fixture.handle().running_config_text();
        assert!(!running.contains(&key(1)), "{running}");
        assert!(
            listed(&running, &format!("wireguard peer {}", key(2))),
            "{running}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36: a peer the router does not list, on a connection it does not have, is refused
/// before anything is sent.
#[tokio::test]
async fn a_peer_the_router_does_not_list_is_refused() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        connection(&fixture);
        for (name, key) in [("Wireguard7", key(3)), ("Wireguard9", key(1))] {
            let refused = vpn_clients::plan_change(
                fixture.context(),
                &VpnClientChange::RemoveWireGuardPeer {
                    name: name.to_owned(),
                    public_key: key,
                },
            )
            .await;

            assert!(
                matches!(refused, Err(DomainError::ItemAbsent)),
                "{name}: {refused:?}"
            );
        }
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36: a peer the router keeps after the removal fails it.
#[tokio::test]
async fn a_peer_the_router_keeps_fails_its_removal() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        connection(&fixture);
        let mut changes = fixture.changes().await?;
        let plan = vpn_clients::plan_change(
            fixture.context(),
            &VpnClientChange::RemoveWireGuardPeer {
                name: "Wireguard7".to_owned(),
                public_key: key(2),
            },
        )
        .await?;

        let outcome = changes.apply_cli(vpn_clients::change_request(&plan)?).await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
