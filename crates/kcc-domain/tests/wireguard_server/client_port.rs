//! The listen port of a WireGuard interface changed through the VPN client planner: the same
//! management change as through the server planner when the interface is a bound server.

use kcc_catalog::Risk;
use kcc_domain::vpn_clients::{self, VpnClientChange};
use kcc_testkit::{FaultInjection, model::Firmware};

use super::helpers::{key, placed_router};
use crate::support::TestResult;

/// A bound server's port is a management change on this path as well, where the topology says
/// kcc is not on it; an unbound connection's port stays a plain write.
#[tokio::test]
async fn the_client_planner_floors_a_bound_servers_port_at_management() -> TestResult {
    let fixture = placed_router(Firmware::V5_1, FaultInjection::default(), true).await?;
    let mut risks = Vec::new();
    for name in ["Wireguard0", "Wireguard1", "Wireguard2"] {
        let operation = vpn_clients::plan_change(
            fixture.context(),
            &VpnClientChange::WireGuardListenPort {
                name: name.to_owned(),
                port: 51900,
            },
        )
        .await?;
        risks.push(operation.risk);
    }
    assert_eq!(risks, [Risk::Management, Risk::Management, Risk::Write]);
    fixture.shutdown().await?;
    Ok(())
}

/// An import that sets the port of a bound server's name is the same management change.
#[tokio::test]
async fn an_import_setting_a_bound_servers_port_is_a_management_change() -> TestResult {
    let fixture = placed_router(Firmware::V5_1, FaultInjection::default(), true).await?;
    let mut risks = Vec::new();
    for name in ["Wireguard0", "Wireguard2"] {
        let text = format!(
            "[Interface]\nListenPort = 51900\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 192.0.2.0/24\n",
            key(7)
        );
        let config = vpn_clients::parse_wireguard_config(&text)?;
        let operation =
            vpn_clients::plan_wireguard_import(fixture.context(), name, &config).await?;
        risks.push(operation.risk);
    }
    assert_eq!(risks, [Risk::Management, Risk::Write]);
    fixture.shutdown().await?;
    Ok(())
}

/// The listen port of a bound server is a management change even when the interface name is
/// lowercase: the case-insensitive matching proves it works.
#[tokio::test]
async fn lowercase_interface_name_on_a_bound_server_is_a_management_change() -> TestResult {
    let fixture = placed_router(Firmware::V5_1, FaultInjection::default(), true).await?;
    let operation = vpn_clients::plan_change(
        fixture.context(),
        &VpnClientChange::WireGuardListenPort {
            name: "wireguard0".to_owned(),
            port: 51900,
        },
    )
    .await?;
    assert_eq!(operation.risk, Risk::Management);
    fixture.shutdown().await?;
    Ok(())
}

/// When `show rc wireguard-server` fails, planning a listen-port change propagates the error.
#[tokio::test]
async fn listen_port_change_fails_when_wireguard_server_read_fails() -> TestResult {
    let fixture = placed_router(
        Firmware::V5_1,
        FaultInjection::default().fail_read_matching("wireguard-server", 100),
        true,
    )
    .await?;
    let outcome = vpn_clients::plan_change(
        fixture.context(),
        &VpnClientChange::WireGuardListenPort {
            name: "Wireguard0".to_owned(),
            port: 51900,
        },
    )
    .await;
    assert!(
        outcome.is_err(),
        "Expected error when wireguard-server read fails"
    );
    fixture.shutdown().await?;
    Ok(())
}
