//! The routing mode of a client peer of a WireGuard server: all traffic adds the IPv4 default
//! range, local and custom networks only removes it, and both are listed first and read back.

use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    vpn_servers::{
        self,
        wireguard::{PeerRouting, WireGuardServerChange},
    },
};
use kcc_testkit::{FaultInjection, model::Firmware};

use super::helpers::{key, lines, router};
use crate::support::{PROFILES, TestResult};

/// Routing all traffic adds the default range to the named peer only; the router lists the
/// peer as routing all traffic afterwards, and the other peer keeps its range.
#[tokio::test]
async fn routing_all_traffic_adds_the_default_range_to_the_named_peer() -> TestResult {
    let fixture = router(Firmware::V5_1, FaultInjection::default()).await?;
    let operation = vpn_servers::plan_wireguard(
        fixture.context(),
        &WireGuardServerChange::PeerRouting {
            interface: "Wireguard0".to_owned(),
            public_key: key(2),
            routing: PeerRouting::AllTraffic,
        },
    )
    .await?;
    assert_eq!(operation.risk, Risk::Write);
    assert_eq!(
        lines(&operation),
        [format!(
            "interface Wireguard0 wireguard peer {} allow-ips 0.0.0.0 0.0.0.0",
            key(2)
        )]
    );
    let request = vpn_servers::change_request(&operation)?;
    let mut changes = fixture.changes().await?;
    drop(changes.apply_cli(request).await?);
    let status = vpn_servers::read_servers(fixture.context()).await?;
    let routing: Vec<PeerRouting> = status
        .wireguard_servers
        .iter()
        .flat_map(|server| server.peers.iter().map(|peer| peer.routing))
        .collect();
    assert_eq!(
        routing,
        [
            PeerRouting::AllTraffic,
            PeerRouting::AllTraffic,
            PeerRouting::LocalAndCustom
        ]
    );
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("allow-ips 192.0.2.0 255.255.255.0")
    );
    fixture.shutdown().await?;
    Ok(())
}

/// Routing local and custom networks only removes the default range, also when it is the
/// peer's sole range (the router then lists no range at all), and removes nothing else.
#[tokio::test]
async fn routing_local_networks_removes_only_the_default_range_even_the_sole_one() -> TestResult {
    let fixture = router(Firmware::V5_1, FaultInjection::default()).await?;
    let operation = vpn_servers::plan_wireguard(
        fixture.context(),
        &WireGuardServerChange::PeerRouting {
            interface: "Wireguard0".to_owned(),
            public_key: key(1),
            routing: PeerRouting::LocalAndCustom,
        },
    )
    .await?;
    assert_eq!(
        lines(&operation),
        [format!(
            "no interface Wireguard0 wireguard peer {} allow-ips 0.0.0.0 0.0.0.0",
            key(1)
        )]
    );
    assert_eq!(operation.risk, Risk::Write);
    let request = vpn_servers::change_request(&operation)?;
    let mut changes = fixture.changes().await?;
    drop(changes.apply_cli(request).await?);
    let status = vpn_servers::read_servers(fixture.context()).await?;
    let routing: Vec<PeerRouting> = status
        .wireguard_servers
        .iter()
        .flat_map(|server| server.peers.iter().map(|peer| peer.routing))
        .collect();
    assert_eq!(routing, [PeerRouting::LocalAndCustom; 3]);
    fixture.shutdown().await?;
    Ok(())
}

/// An acknowledged routing change that changed nothing fails its read-back.
#[tokio::test]
async fn an_acknowledged_routing_change_that_changed_nothing_fails_its_read_back() -> TestResult {
    let fixture = router(
        Firmware::V5_1,
        FaultInjection::default().silent_noop_path("parse"),
    )
    .await?;
    let operation = vpn_servers::plan_wireguard(
        fixture.context(),
        &WireGuardServerChange::PeerRouting {
            interface: "Wireguard0".to_owned(),
            public_key: key(1),
            routing: PeerRouting::LocalAndCustom,
        },
    )
    .await?;
    let request = vpn_servers::change_request(&operation)?;
    let mut changes = fixture.changes().await?;
    let outcome = changes.apply_cli(request).await;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// A peer, a server or a mode the router does not have in that very form is refused before
/// anything is sent: an unknown or case-changed key, the mode the peer already has.
#[tokio::test]
async fn a_routing_change_is_refused_before_anything_is_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = router(firmware, FaultInjection::default()).await?;
        let lowered = key(1).to_ascii_lowercase();
        for (interface, public_key, routing, absent) in [
            ("Wireguard0", key(9), PeerRouting::AllTraffic, true),
            ("Wireguard0", lowered, PeerRouting::LocalAndCustom, true),
            ("Wireguard1", key(1), PeerRouting::AllTraffic, true),
            ("wireguard0", key(2), PeerRouting::AllTraffic, true),
            ("Wireguard0", key(1), PeerRouting::AllTraffic, false),
            ("Wireguard0", key(2), PeerRouting::LocalAndCustom, false),
        ] {
            let outcome = vpn_servers::plan_wireguard(
                fixture.context(),
                &WireGuardServerChange::PeerRouting {
                    interface: interface.to_owned(),
                    public_key,
                    routing,
                },
            )
            .await;
            if absent {
                assert!(
                    matches!(outcome, Err(DomainError::ItemAbsent)),
                    "{interface}: {outcome:?}"
                );
            } else {
                assert!(
                    matches!(outcome, Err(DomainError::Validation { issues: _ })),
                    "{interface}: {outcome:?}"
                );
            }
        }
        assert_eq!(
            fixture.commands_sent(),
            Vec::<String>::new(),
            "{firmware:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Only the real IPv4 default range reads as all traffic: halves of the address space and a
/// range that merely starts at `0.0.0.0` read as local and custom networks.
#[tokio::test]
async fn only_the_real_default_range_reads_as_all_traffic() -> TestResult {
    let fixture = router(Firmware::V5_1, FaultInjection::default()).await?;
    for (peer, address, mask) in [
        (key(4), "0.0.0.0", "128.0.0.0"),
        (key(4), "128.0.0.0", "128.0.0.0"),
        (key(5), "0.0.0.0", "255.0.0.0"),
        (key(6), "192.0.2.0", "0.0.0.0"),
    ] {
        for line in [
            format!("interface Wireguard1 wireguard peer {peer}"),
            format!("interface Wireguard1 wireguard peer {peer} allow-ips {address} {mask}"),
        ] {
            assert!(fixture.handle().configure(&line), "{line}");
        }
    }
    let status = vpn_servers::read_servers(fixture.context()).await?;
    let held: Vec<(String, PeerRouting)> = status
        .wireguard_servers
        .iter()
        .filter(|server| server.interface == "Wireguard1")
        .flat_map(|server| server.peers.iter())
        .map(|peer| (peer.public_key.clone(), peer.routing))
        .collect();
    assert_eq!(
        held,
        [
            (key(3), PeerRouting::LocalAndCustom),
            (key(4), PeerRouting::LocalAndCustom),
            (key(5), PeerRouting::LocalAndCustom),
            (key(6), PeerRouting::LocalAndCustom),
        ]
    );
    fixture.shutdown().await?;
    Ok(())
}

/// The other peers of the server are neighbours that must stay: a neighbour that lost or
/// gained the default range while the change was applied fails the read-back.
#[tokio::test]
async fn a_neighbour_peer_whose_routing_changed_fails_the_read_back() -> TestResult {
    for (target, routing, during) in [
        (
            key(2),
            PeerRouting::AllTraffic,
            format!(
                "no interface Wireguard0 wireguard peer {} allow-ips 0.0.0.0 0.0.0.0",
                key(1)
            ),
        ),
        (
            key(1),
            PeerRouting::LocalAndCustom,
            format!(
                "interface Wireguard0 wireguard peer {} allow-ips 0.0.0.0 0.0.0.0",
                key(2)
            ),
        ),
    ] {
        let fixture = router(Firmware::V5_1, FaultInjection::default()).await?;
        let operation = vpn_servers::plan_wireguard(
            fixture.context(),
            &WireGuardServerChange::PeerRouting {
                interface: "Wireguard0".to_owned(),
                public_key: target,
                routing,
            },
        )
        .await?;
        let request = vpn_servers::change_request(&operation)?;
        assert!(fixture.handle().configure(&during), "{during}");
        let mut changes = fixture.changes().await?;
        let outcome = changes.apply_cli(request).await;
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{during}: {outcome:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
