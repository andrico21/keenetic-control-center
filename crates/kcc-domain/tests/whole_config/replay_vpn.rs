//! (B) The VPN client operations, run on every VPN client interface of the replayed
//! configuration and on a synthetic interface of every other kind.

use kcc_domain::{
    DomainError, DomainId,
    vpn_clients::{self, VpnClientChange, WireGuardAsc, secrets::CredentialTarget},
};
use kcc_rci::ObjectName;
use secrecy::SecretString;
use serde_json::Value;

use crate::{
    capture::TestResult,
    outcome,
    replay_ops::{Outcomes, Replayed, send},
    support::Fixture,
};

/// Interface name prefixes of the VPN client kinds.
const CLIENT_PREFIXES: &[&str] = &[
    "Wireguard",
    "OpenVPN",
    "IPSec",
    "L2TP",
    "PPTP",
    "SSTP",
    "ZeroTier",
    "OpenConnect",
    "Proxy",
];

/// A synthetic WireGuard key made at run time, so no key-shaped literal is committed.
fn key(byte: u8) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    STANDARD.encode([byte; 32])
}

/// The VPN client interfaces of `rc`, and the first peer key of each WireGuard one.
pub(crate) fn clients(rc: &Value) -> Vec<(String, Option<String>)> {
    rc.get("interface")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(name, _)| {
            CLIENT_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix))
        })
        .map(|(name, node)| {
            let peer = node
                .pointer("/wireguard/peer/0/key")
                .and_then(Value::as_str)
                .map(str::to_owned);
            (name.clone(), peer)
        })
        .collect()
}

/// Every non-secret change of the interface `name` whose first peer key is `peer`.
fn changes(name: &str, peer: &str) -> Vec<VpnClientChange> {
    let (target, peer_key) = (name.to_owned(), peer.to_owned());
    vec![
        VpnClientChange::Enabled {
            name: target.clone(),
            enabled: true,
        },
        VpnClientChange::Enabled {
            name: target.clone(),
            enabled: false,
        },
        VpnClientChange::Delete {
            name: target.clone(),
        },
        VpnClientChange::GenerateWireGuardPrivateKey {
            name: target.clone(),
        },
        VpnClientChange::WireGuardListenPort {
            name: target.clone(),
            port: 51_820,
        },
        VpnClientChange::WireGuardPeer {
            name: target.clone(),
            public_key: key(31),
        },
        VpnClientChange::WireGuardEndpoint {
            name: target.clone(),
            public_key: peer_key.clone(),
            address: "198.51.100.31".to_owned(),
            port: 51_820,
        },
        VpnClientChange::WireGuardAllowedIp {
            name: target.clone(),
            public_key: peer_key.clone(),
            address: "198.51.100.0".to_owned(),
            mask: "255.255.255.0".to_owned(),
        },
        VpnClientChange::WireGuardAllowedIpRemove {
            name: target.clone(),
            public_key: peer_key.clone(),
            address: "198.51.100.0".to_owned(),
            mask: "255.255.255.0".to_owned(),
        },
        VpnClientChange::WireGuardKeepalive {
            name: target.clone(),
            public_key: peer_key.clone(),
            seconds: 25,
        },
        VpnClientChange::WireGuardAsc {
            name: target.clone(),
            asc: WireGuardAsc::new(vec!["1".to_owned(); 9]),
        },
        VpnClientChange::RemoveWireGuardPeer {
            name: target,
            public_key: peer_key,
        },
    ]
}

/// Changes on synthetic interfaces of the kinds the configuration may lack.
fn synthetic() -> Vec<VpnClientChange> {
    let named = |name: &str| name.to_owned();
    vec![
        VpnClientChange::Create {
            name: named("Wireguard31"),
        },
        VpnClientChange::ZeroTierNetwork {
            name: named("ZeroTier0"),
            network_id: "0000000000000031".to_owned(),
        },
        VpnClientChange::ZeroTierAcceptRoutes {
            name: named("ZeroTier0"),
            enabled: true,
        },
        VpnClientChange::ZeroTierAcceptAddresses {
            name: named("ZeroTier0"),
            enabled: true,
        },
        VpnClientChange::OpenVpnAcceptRoutes {
            name: named("OpenVPN0"),
            enabled: true,
        },
        VpnClientChange::OpenVpnNameServers {
            name: named("OpenVPN0"),
            enabled: true,
        },
        VpnClientChange::OpenConnectProtocol {
            name: named("OpenConnect0"),
            protocol: "anyconnect".to_owned(),
        },
        VpnClientChange::OpenConnectAcceptAddresses {
            name: named("OpenConnect0"),
            enabled: true,
        },
        VpnClientChange::OpenConnectAcceptRoutes {
            name: named("OpenConnect0"),
            enabled: true,
        },
        VpnClientChange::ProxyProtocol {
            name: named("Proxy0"),
            protocol: "socks5".to_owned(),
        },
        VpnClientChange::ProxyUpstream {
            name: named("Proxy0"),
            host: "198.51.100.31".to_owned(),
            port: Some(1_080),
        },
        VpnClientChange::IkePolicy {
            name: named("policy-31"),
        },
        VpnClientChange::IkeProposal {
            name: named("proposal-31"),
        },
        VpnClientChange::IpsecProfile {
            name: named("profile-31"),
        },
        VpnClientChange::IpsecTransformSet {
            name: named("transform-31"),
        },
        VpnClientChange::CryptoMap {
            name: named("map-31"),
        },
    ]
}

/// Plans `change` through the planner the Web, CLI and MCP use and sends it.
async fn one(fixture: &Fixture, change: &VpnClientChange) -> TestResult<outcome::Outcome> {
    let planned = vpn_clients::plan_change(fixture.context(), change).await;
    send(
        fixture,
        planned.and_then(|op| vpn_clients::change_request(&op)),
    )
    .await
}

/// The credential of every kind set on a synthetic interface, and the WireGuard keys
/// imported and set on each WireGuard interface.
async fn secrets(fixture: &Fixture, out: &mut Outcomes) -> TestResult {
    let domain = DomainId::VpnClients;
    let target: ObjectName = "Wireguard0".parse()?;
    let others: [(&'static str, CredentialTarget); 5] = [
        ("ppp_password", CredentialTarget::Ppp(target.clone())),
        (
            "ipsec_psk",
            CredentialTarget::IpsecInterface(target.clone()),
        ),
        ("ike_psk", CredentialTarget::Ike(target.clone())),
        (
            "profile_psk",
            CredentialTarget::ProfilePreshared(target.clone()),
        ),
        ("profile_xauth", CredentialTarget::ProfileXauth(target)),
    ];
    for (op, credential) in others {
        let mut changes = fixture.changes().await?;
        let result = vpn_clients::secrets::apply(
            &mut changes,
            fixture.context(),
            &credential,
            SecretString::from(key(36)),
        )
        .await
        .map(drop)
        .map_err(DomainError::from);
        drop(changes);
        out.push(Replayed::new(domain, op, outcome::of(&result)));
    }
    Ok(())
}

/// Runs every VPN client operation; `wireguard_import` and `wireguard_peer_psk` on each
/// WireGuard interface with synthetic keys.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    let domain = DomainId::VpnClients;
    let mut planned = synthetic();
    for (name, peer) in clients(rc) {
        planned.extend(changes(&name, peer.as_deref().unwrap_or("peer-key-31")));
        let config = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 198.51.100.31/32\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.1:51820\n",
            key(32),
            key(33)
        );
        let imported = match vpn_clients::parse_wireguard_config(&config) {
            Ok(parsed) => vpn_clients::plan_wireguard_import(fixture.context(), &name, &parsed)
                .await
                .and_then(|op| vpn_clients::change_request(&op)),
            Err(_) => Err(DomainError::InvalidCliToken),
        };
        out.push(Replayed::new(
            domain,
            "wireguard_import",
            send(fixture, imported).await?,
        ));
        let psk = vpn_clients::plan_wireguard_peer_psk(
            fixture.context(),
            &name,
            &key(34),
            SecretString::from(key(35)),
        )
        .and_then(|op| vpn_clients::change_request(&op));
        out.push(Replayed::new(
            domain,
            "wireguard_peer_psk",
            send(fixture, psk).await?,
        ));
    }
    for change in planned {
        let outcome = one(fixture, &change).await?;
        out.push(Replayed::of_change(domain, &change, outcome));
    }
    secrets(fixture, out).await
}
