//! The WireGuard VPN server of 5.2: the listen port (a management change) and the routing mode
//! of a client peer, both listed first in the router's spelling, built from the VPN client
//! lines and read back together with the neighbours that must stay.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "wireguard_server/client_port.rs"]
mod client_port;
#[path = "wireguard_server/helpers.rs"]
mod helpers;
#[path = "wireguard_server/routing.rs"]
mod routing;
mod support;

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    vpn_servers::{
        self,
        wireguard::{PeerRouting, WireGuardServerChange},
    },
};
use kcc_testkit::{FaultInjection, model::Firmware};
use serde_json::json;

use crate::{
    helpers::{key, lines, placed_router, router},
    support::{PROFILES, TestResult},
};

/// The listen port of a server and the routing of its peers are read, with whole public keys
/// and no secret.
#[tokio::test]
async fn the_server_read_lists_the_port_and_each_peers_routing() -> TestResult {
    for firmware in PROFILES {
        let fixture = router(firmware, FaultInjection::default()).await?;
        let status = vpn_servers::read_servers(fixture.context()).await?;
        let shown = serde_json::to_value(&status.wireguard_servers)?;
        assert_eq!(
            shown,
            json!([
                {"interface": "Wireguard0", "listen_port": 51_820_u16, "peers": [
                    {"public_key": key(1), "name": null, "enabled": true, "routing": "all_traffic"},
                    {"public_key": key(2), "name": null, "enabled": true, "routing": "local_and_custom"},
                ]},
                {"interface": "Wireguard1", "listen_port": 51_821_u16, "peers": [
                    {"public_key": key(3), "name": null, "enabled": true, "routing": "local_and_custom"},
                ]},
            ]),
            "{firmware:?}"
        );
        assert!(!shown.to_string().contains("private"), "{firmware:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A listen port change is a management change whatever the topology says; it names only the
/// interface the router lists, and it is read back with the other server's port.
#[tokio::test]
async fn a_listen_port_change_is_a_management_change_read_back_with_the_neighbours() -> TestResult {
    let fixture = router(Firmware::V5_1, FaultInjection::default()).await?;
    let change = WireGuardServerChange::ListenPort {
        interface: "Wireguard0".to_owned(),
        port: 51900,
    };
    let operation = vpn_servers::plan_wireguard(fixture.context(), &change).await?;
    assert_eq!(operation.risk, Risk::Management);
    assert_eq!(operation.permission, Permission::Write);
    assert_eq!(
        lines(&operation),
        ["interface Wireguard0 wireguard listen-port 51900"]
    );
    let expected: Vec<String> = operation
        .verify
        .iter()
        .map(|spec| spec.expected.to_string())
        .collect();
    assert_eq!(
        expected,
        [
            r#"["interface","Wireguard0","wireguard","listen-port","51900"]"#,
            r#"["interface","Wireguard1","wireguard","listen-port","51821"]"#,
        ]
    );
    let request = vpn_servers::change_request(&operation)?;
    let mut changes = fixture.changes().await?;
    drop(changes.apply_cli(request).await?);
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("wireguard listen-port 51900")
    );
    fixture.shutdown().await?;
    Ok(())
}

/// The listen port stays a management change where a routing change is a plain write.
///
/// The topology places kcc's connection off the server, but the port is where remote clients
/// connect, and no topology says that none of them is kcc.
#[tokio::test]
async fn the_port_stays_management_where_the_topology_says_write() -> TestResult {
    let fixture = router(Firmware::V5_1, FaultInjection::default()).await?;
    let routing = vpn_servers::plan_wireguard(
        fixture.context(),
        &WireGuardServerChange::PeerRouting {
            interface: "Wireguard0".to_owned(),
            public_key: key(2),
            routing: PeerRouting::AllTraffic,
        },
    )
    .await?;
    let port = vpn_servers::plan_wireguard(
        fixture.context(),
        &WireGuardServerChange::ListenPort {
            interface: "Wireguard0".to_owned(),
            port: 51900,
        },
    )
    .await?;
    assert_eq!((routing.risk, port.risk), (Risk::Write, Risk::Management));
    fixture.shutdown().await?;
    Ok(())
}

/// A router that cannot place kcc's connection fails closed: even a routing change is a
/// management change.
#[tokio::test]
async fn a_router_that_cannot_place_kcc_fails_closed() -> TestResult {
    let fixture = placed_router(Firmware::V5_1, FaultInjection::default(), false).await?;
    let routing = vpn_servers::plan_wireguard(
        fixture.context(),
        &WireGuardServerChange::PeerRouting {
            interface: "Wireguard0".to_owned(),
            public_key: key(2),
            routing: PeerRouting::AllTraffic,
        },
    )
    .await?;
    assert_eq!(routing.risk, Risk::Management);
    fixture.shutdown().await?;
    Ok(())
}

/// A router that acknowledges the line and keeps the old port is not read back as changed.
#[tokio::test]
async fn an_acknowledged_port_change_that_changed_nothing_fails_its_read_back() -> TestResult {
    let fixture = router(
        Firmware::V5_1,
        FaultInjection::default().silent_noop_path("parse"),
    )
    .await?;
    let operation = vpn_servers::plan_wireguard(
        fixture.context(),
        &WireGuardServerChange::ListenPort {
            interface: "Wireguard0".to_owned(),
            port: 51900,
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
    assert!(
        fixture
            .handle()
            .running_config_text()
            .contains("wireguard listen-port 51820")
    );
    fixture.shutdown().await?;
    Ok(())
}

/// The other server's port is a neighbour that must stay: a router whose other server port
/// changed while the change was applied fails the read-back.
#[tokio::test]
async fn a_neighbour_port_changed_during_the_change_fails_its_read_back() -> TestResult {
    let fixture = router(Firmware::V5_1, FaultInjection::default()).await?;
    let operation = vpn_servers::plan_wireguard(
        fixture.context(),
        &WireGuardServerChange::ListenPort {
            interface: "Wireguard0".to_owned(),
            port: 51900,
        },
    )
    .await?;
    let request = vpn_servers::change_request(&operation)?;
    assert!(
        fixture
            .handle()
            .configure("interface Wireguard1 wireguard listen-port 51999")
    );
    let mut changes = fixture.changes().await?;
    let outcome = changes.apply_cli(request).await;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// A port change that cannot be made is refused before anything is sent.
///
/// That is a server the router does not list in that spelling (another letter case, a
/// connection that is no server, a hostile name), a port of 0, and the port the server or
/// another server has.
#[tokio::test]
async fn a_port_change_is_refused_before_anything_is_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = router(firmware, FaultInjection::default()).await?;
        for (interface, port, absent) in [
            ("wireguard0", 51900_u16, true),
            ("Wireguard2", 51900, true),
            ("Wireguard0; system reboot", 51900, true),
            ("Wireguard0", 0, false),
            ("Wireguard0", 51820, false),
            ("Wireguard0", 51821, false),
        ] {
            let outcome = vpn_servers::plan_wireguard(
                fixture.context(),
                &WireGuardServerChange::ListenPort {
                    interface: interface.to_owned(),
                    port,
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
                    "{interface} {port}: {outcome:?}"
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
