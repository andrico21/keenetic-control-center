//! WireGuard peers.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    vpn_clients::{self, VpnClientChange},
};
use kcc_testkit::{FaultInjection, model::Firmware};
use serde_json::{Value, json};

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

/// A connection `Wireguard7` served with the `wireguard.peer` member `peers`.
///
/// The member replaces the rows the router derives from its configuration, which makes the
/// keyed read-back the only check that can fail.
async fn with_peer_rows(firmware: Firmware, peers: Value) -> TestResult<Fixture> {
    let faults =
        FaultInjection::default().rc_override("/interface/Wireguard7/wireguard/peer", peers);
    let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
    connection(&fixture);
    Ok(fixture)
}

/// Removes the peer `public_key` of `Wireguard7` and returns the workflow's outcome.
async fn removed(fixture: &Fixture, public_key: String) -> TestResult<Result<(), WorkflowError>> {
    let mut changes = fixture.changes().await?;
    let plan = vpn_clients::plan_change(
        fixture.context(),
        &VpnClientChange::RemoveWireGuardPeer {
            name: "Wireguard7".to_owned(),
            public_key,
        },
    )
    .await?;
    Ok(changes
        .apply_cli(vpn_clients::change_request(&plan)?)
        .await
        .map(drop))
}

/// Todo 36: where the router keeps its peers as rows, the removal is read back by the row's
/// key and fails closed.
///
/// A row the router still lists with the key, a row that is a string, an object under another
/// member name, a single object, a number and `null` never show the peer gone, though the
/// configuration line is gone.
#[tokio::test]
async fn a_peer_row_that_does_not_show_the_peer_gone_fails_the_removal() -> TestResult {
    let kept = [
        json!([{"key": key(1)}, {"key": key(2)}]),
        json!([key(1)]),
        json!([{"public-key": key(1)}]),
        json!({"key": key(2)}),
        json!(3_u8),
        Value::Null,
    ];
    for firmware in PROFILES {
        for rows in &kept {
            let fixture = with_peer_rows(firmware, rows.clone()).await?;

            let outcome = removed(&fixture, key(1)).await?;

            assert!(
                matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                "{firmware:?}: {rows}: {outcome:?}"
            );
            let running = fixture.handle().running_config_text();
            assert!(!running.contains(&key(1)), "the line is gone: {running}");
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// Todo 36: the same removal is done when the rows are the other peer's only.
#[tokio::test]
async fn a_peer_row_list_without_the_key_shows_the_peer_gone() -> TestResult {
    for firmware in PROFILES {
        let fixture = with_peer_rows(firmware, json!([{"key": key(2)}])).await?;

        let outcome = removed(&fixture, key(1)).await?;

        assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36: a router that lists one key twice is refused as ambiguous before anything is sent.
#[tokio::test]
async fn a_peer_key_listed_twice_is_ambiguous_and_nothing_is_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = with_peer_rows(firmware, json!([{"key": key(1)}, {"key": key(1)}])).await?;

        let refused = vpn_clients::plan_change(
            fixture.context(),
            &VpnClientChange::RemoveWireGuardPeer {
                name: "Wireguard7".to_owned(),
                public_key: key(1),
            },
        )
        .await;

        assert!(
            matches!(refused, Err(DomainError::ItemAmbiguous)),
            "{firmware:?}: {refused:?}"
        );
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36: the only peer of a connection is removed and verified, though the router then lists
/// no `wireguard` member for the connection at all.
#[tokio::test]
async fn the_last_peer_of_a_connection_is_removed_and_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "interface Wireguard7".to_owned(),
            format!("interface Wireguard7 wireguard peer {}", key(1)),
            format!(
                "interface Wireguard7 wireguard peer {} allow-ips 192.0.2.0 255.255.255.0",
                key(1)
            ),
        ] {
            assert!(fixture.handle().configure(&line), "{line}");
        }

        let outcome = removed(&fixture, key(1)).await?;

        assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        let running = fixture.handle().running_config_text();
        assert!(!running.contains(&key(1)), "{firmware:?}: {running}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36 (MD8): the removal of a peer on a router whose management path kcc cannot tell is
/// a management change, not a plain write.
///
/// The router that is reached directly (`a_peer_is_removed_by_its_key_and_verified`) classifies
/// the same removal as `Write`.
#[tokio::test]
async fn a_peer_removal_that_may_cut_the_management_path_is_management() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_unreached(firmware).await?;
        connection(&fixture);

        let plan = vpn_clients::plan_change(
            fixture.context(),
            &VpnClientChange::RemoveWireGuardPeer {
                name: "Wireguard7".to_owned(),
                public_key: key(1),
            },
        )
        .await?;

        assert_eq!(plan.risk, Risk::Management, "{firmware:?}");
        assert_eq!(
            removals(&fixture),
            Vec::<String>::new(),
            "planning sends nothing"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
