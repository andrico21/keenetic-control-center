//! (B) The VPN server changes and credentials, replayed on synthetic values and on the
//! WireGuard interfaces of the configuration.

use kcc_domain::{
    DomainError, DomainId,
    router_users::protection::OwnLogins,
    vpn_clients,
    vpn_clients::secrets::CredentialTarget,
    vpn_servers::{self, VpnServerChange},
};
use kcc_rci::ObjectName;
use kcc_testkit::DEFAULT_LOGIN;
use secrecy::SecretString;
use serde_json::Value;

use crate::{
    capture::TestResult,
    outcome,
    replay_ops::{Outcomes, Replayed, go, keys, send},
    support::Fixture,
};

/// Every VPN server change on synthetic values and on each WireGuard interface of `rc`.
fn server_changes(rc: &Value) -> Vec<VpnServerChange> {
    let named = |name: &str| name.to_owned();
    let mut planned = vec![
        VpnServerChange::VpnInterface {
            interface: named("Bridge0"),
        },
        VpnServerChange::VpnPool {
            begin: named("192.0.2.100"),
            size: Some(10),
        },
        VpnServerChange::VpnDns {
            primary: named("192.0.2.53"),
            secondary: Some(named("198.51.100.53")),
        },
        VpnServerChange::SstpInterface {
            interface: named("Bridge0"),
        },
        VpnServerChange::SstpPool {
            begin: named("192.0.2.100"),
            size: Some(10),
        },
        VpnServerChange::SstpDns {
            primary: named("192.0.2.53"),
            secondary: None,
        },
        VpnServerChange::OpenConnectInterface {
            interface: named("Bridge0"),
        },
        VpnServerChange::OpenConnectPool {
            begin: named("192.0.2.100"),
            size: Some(10),
        },
        VpnServerChange::OpenConnectRoute {
            address: named("198.51.100.0"),
            mask: named("255.255.255.0"),
        },
        VpnServerChange::OpenConnectDns {
            primary: named("192.0.2.53"),
            secondary: None,
        },
        VpnServerChange::IpsecMap {
            name: named("map-31"),
        },
        VpnServerChange::IpsecVirtualIp {
            name: named("map-31"),
            enabled: true,
        },
        VpnServerChange::IpsecVirtualIpPool {
            name: named("map-31"),
            begin: named("192.0.2.100"),
            end: Some(named("192.0.2.120")),
            size: None,
        },
        VpnServerChange::IpsecVirtualIpDns {
            name: named("map-31"),
            primary: named("192.0.2.53"),
            secondary: None,
        },
    ];
    for service in [
        vpn_servers::VpnServerService::Vpn,
        vpn_servers::VpnServerService::Sstp,
        vpn_servers::VpnServerService::Ipsec,
        vpn_servers::VpnServerService::OpenConnect,
    ] {
        planned.push(VpnServerChange::Service {
            service,
            enabled: true,
        });
    }
    for interface in keys(rc, "/interface")
        .into_iter()
        .filter(|name| name.starts_with("Wireguard"))
    {
        planned.push(VpnServerChange::WireGuardInterface {
            interface,
            enabled: true,
        });
    }
    planned
}

/// Every VPN server change, and the server credentials.
async fn servers(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let router = fixture.context();
    for change in server_changes(rc) {
        let planned = vpn_servers::plan_change(router, &change)
            .and_then(|op| vpn_servers::change_request(&op));
        let outcome = send(fixture, planned).await?;
        out.push(Replayed::of_change(DomainId::VpnServers, &change, outcome));
    }
    let own = OwnLogins::new(DEFAULT_LOGIN, None)?;
    let user: ObjectName = "user-31".parse()?;
    let password = vpn_servers::secrets::plan_password(
        router,
        &user,
        &own,
        SecretString::from("pw-31".to_owned()),
    )
    .and_then(|op| vpn_servers::secrets::password_request(&op));
    go(fixture, out, (DomainId::VpnServers, "password"), password).await?;
    let ike: ObjectName = "map-31".parse()?;
    let mut changes = fixture.changes().await?;
    let planned = vpn_servers::secrets::plan_ike_psk(
        router,
        ike.clone(),
        SecretString::from("pw-31".to_owned()),
    );
    let result = match planned {
        Ok(_op) => vpn_clients::secrets::apply(
            &mut changes,
            router,
            &CredentialTarget::Ike(ike),
            SecretString::from("pw-31".to_owned()),
        )
        .await
        .map(drop)
        .map_err(DomainError::from),
        Err(error) => Err(error),
    };
    drop(changes);
    out.push(Replayed::new(
        DomainId::VpnServers,
        "ike_psk",
        outcome::of(&result),
    ));
    Ok(())
}

/// Every operation of this module.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    servers(fixture, rc, out).await
}
