//! VPN client changes and the WireGuard peers read on the answers a real KN-1811 on
//! 5.1.10 gives: a bridge's `inherit` as one object, and each WireGuard connection's peers
//! as `wireguard.peer[]` in both `show interface` and `show rc interface`.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use kcc_domain::{
    DomainError,
    vpn_clients::{self, VpnClientChange},
};
use kcc_testkit::{
    FakeRouter, log_capture,
    model::{Firmware, Model, Profile},
};
use serde_json::{Map, Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The real-shape `show interface` fixture.
const INTERFACES: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// The real-shape `show rc interface` fixture.
const RC_INTERFACES: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-interface.json");

/// The fixture answers: `show interface` and the `interface` configuration node.
fn answers() -> TestResult<(Value, Value)> {
    let shown: Value = serde_json::from_str(INTERFACES)?;
    let whole: Value = serde_json::from_str(RC_INTERFACES)?;
    let node = whole.get("interface").cloned().ok_or("no interface node")?;
    Ok((shown, node))
}

/// A KN-1811 on `firmware` answering `shown` and the configuration node `configured`.
async fn spawned(firmware: Firmware, shown: Value, configured: Value) -> TestResult<Fixture> {
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
        .show_fixture("interface", shown)
        .rc_fixture("/interface", configured);
    Fixture::spawn_builder(builder, None).await
}

/// Every change of the VPN page that reads the interfaces before it is planned: enable,
/// disable, remove, and the peer edits and additions of `Wireguard0`.
fn page_changes() -> Vec<VpnClientChange> {
    let name = "Wireguard0".to_owned();
    let key = STANDARD.encode([9_u8; 32]);
    vec![
        VpnClientChange::Enabled {
            name: name.clone(),
            enabled: true,
        },
        VpnClientChange::Enabled {
            name: name.clone(),
            enabled: false,
        },
        VpnClientChange::Delete { name: name.clone() },
        VpnClientChange::WireGuardListenPort {
            name: name.clone(),
            port: 51_821,
        },
        VpnClientChange::WireGuardPeer {
            name: name.clone(),
            public_key: key.clone(),
        },
        VpnClientChange::WireGuardEndpoint {
            name: name.clone(),
            public_key: key.clone(),
            address: "198.51.100.30".to_owned(),
            port: 51_820,
        },
        VpnClientChange::WireGuardAllowedIp {
            name: name.clone(),
            public_key: key.clone(),
            address: "192.0.2.0".to_owned(),
            mask: "255.255.255.0".to_owned(),
        },
        VpnClientChange::WireGuardKeepalive {
            name,
            public_key: key,
            seconds: 25,
        },
    ]
}

/// Todo 32: every VPN page change of an existing connection is planned on the real
/// answers, whose `Bridge0.inherit` is one object `{interface}`; none fails with an answer
/// kcc could not read.
#[tokio::test]
async fn the_vpn_page_changes_are_planned_on_the_real_answers() -> TestResult {
    for firmware in PROFILES {
        let (shown, configured) = answers()?;
        let fixture = spawned(firmware, shown, configured).await?;
        let mut outcomes = Vec::new();
        for change in page_changes() {
            outcomes.push(vpn_clients::plan_change(fixture.context(), &change).await);
        }
        fixture.shutdown().await?;
        for outcome in outcomes {
            if let Err(error) = outcome {
                let unreadable = matches!(error, DomainError::UnreadableAnswer(_));
                return Err(format!("{firmware:?} (unreadable: {unreadable}): {error}").into());
            }
        }
    }
    Ok(())
}

/// The serialized connection `id` of the VPN clients read.
fn client<'read>(clients: &'read Value, id: &str) -> TestResult<&'read Value> {
    clients
        .as_array()
        .into_iter()
        .flatten()
        .find(|client| client.get("id").and_then(Value::as_str) == Some(id))
        .ok_or_else(|| format!("no connection {id}").into())
}

/// The serialized peers of the connection `id` in the VPN clients read, keyed by their
/// whole public keys.
fn peers<'read>(clients: &'read Value, id: &str) -> TestResult<&'read Map<String, Value>> {
    let client = client(clients, id)?;
    client
        .pointer("/wireguard/peers")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{id} has no peers keyed by their keys: {client}").into())
}

/// The first serialized peer of the connection `id` in the VPN clients read.
fn peer(clients: &Value, id: &str) -> TestResult<Value> {
    peers(clients, id)?
        .values()
        .next()
        .cloned()
        .ok_or_else(|| format!("{id} has no peer").into())
}

/// Todo 32 and todo 37: every peer of every WireGuard connection reads from the real answers.
///
/// Joined by its public key: what the configuration holds (comment, endpoint, allowed
/// addresses, keepalive, whether a preshared key is set) and what the status holds
/// (description, enabled, online, last handshake, transfer counters, the remote endpoint).
/// The peers are keyed by their whole public keys, and the router's own key is whole too.
#[tokio::test]
async fn the_wireguard_peers_read_from_the_real_answers() -> TestResult {
    for firmware in PROFILES {
        let (shown, configured) = answers()?;
        let fixture = spawned(firmware, shown, configured).await?;
        let clients = serde_json::to_value(vpn_clients::read_clients(fixture.context()).await?)?;
        fixture.shutdown().await?;

        let first = peer(&clients, "Wireguard0")?;
        for (field, expected) in [
            ("public-key", json!("peer-key-1")),
            ("comment", json!("peer-1")),
            ("description", json!("peer-1")),
            ("enabled", json!(true)),
            ("online", json!(true)),
            ("endpoint", json!(["198.51.100.11:51820"])),
            (
                "allow-ips",
                json!([
                    "192.0.2.0",
                    "255.255.255.0",
                    "198.51.100.0",
                    "255.255.255.128"
                ]),
            ),
            ("keepalive-interval", json!(["25"])),
            ("preshared-key", json!({"present": true})),
            ("last-handshake", json!(42_u32)),
            ("rxbytes", json!(2048_u32)),
            ("txbytes", json!(1024_u32)),
            ("remote-endpoint-address", json!("198.51.100.21")),
            ("remote-port", json!(51_820_u32)),
        ] {
            assert_eq!(first.get(field), Some(&expected), "{firmware:?} {field}");
        }
        let third = peer(&clients, "Wireguard2")?;
        assert_eq!(third.get("enabled"), Some(&json!(false)), "{firmware:?}");
        assert_eq!(third.get("endpoint"), Some(&json!(["198.51.100.13:51820"])));
        let second = peer(&clients, "Wireguard1")?;
        assert_eq!(second.get("comment"), Some(&json!("peer-2")));
        let side = client(&clients, "Wireguard0")?
            .get("wireguard")
            .ok_or("WireGuard details")?;
        assert_eq!(side.get("public-key"), Some(&json!("router-key-1")));
        assert_eq!(side.get("fingerprint"), None, "the key is whole");
        assert_eq!(
            peers(&clients, "Wireguard0")?.keys().collect::<Vec<_>>(),
            ["peer-key-1"],
            "{firmware:?}: keyed by the whole key"
        );
        assert_eq!(side.get("listen-port"), Some(&json!("51820")));
        assert_eq!(side.get("private-key"), Some(&json!({"present": true})));
    }
    Ok(())
}

/// Todo 32 and todo 37: no planted secret reaches the read, serialized or debug-printed, or
/// the log; the public keys are read whole.
///
/// A private key, a preshared key, an unknown key-like member and the public keys of a peer
/// and of the router are planted in both answers; each public key is in the read whole, and
/// the secrets are in neither the read nor the log.
#[tokio::test]
async fn planted_wireguard_secrets_leave_neither_the_read_nor_the_log() -> TestResult {
    let secret = ["PLANTED", "WG", "SECRET"].join("-");
    let peer_key = format!("{}=", "+/v7".repeat(10));
    let router_key = format!("{}=", "+vr6".repeat(10));
    let (mut shown, mut configured) = answers()?;
    for (answer, member) in [(&mut shown, "public-key"), (&mut configured, "key")] {
        if let Some(peer) = answer
            .pointer_mut("/Wireguard0/wireguard/peer/0")
            .and_then(Value::as_object_mut)
        {
            drop(peer.insert(member.to_owned(), json!(peer_key)));
        }
    }
    for answer in [&mut shown, &mut configured] {
        if let Some(tunnel) = answer
            .pointer_mut("/Wireguard0/wireguard")
            .and_then(Value::as_object_mut)
        {
            drop(tunnel.insert("public-key".to_owned(), json!(router_key)));
        }
    }
    for tunnel in [
        shown.pointer_mut("/Wireguard0/wireguard"),
        configured.pointer_mut("/Wireguard0/wireguard"),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(members) = tunnel.as_object_mut() {
            drop(members.insert("private-key".to_owned(), json!(secret)));
        }
    }
    for row in [
        shown.pointer_mut("/Wireguard0/wireguard/peer/0"),
        configured.pointer_mut("/Wireguard0/wireguard/peer/0"),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(members) = row.as_object_mut() {
            drop(members.insert("preshared-key".to_owned(), json!(secret)));
            drop(members.insert("obfs-key".to_owned(), json!(secret)));
        }
    }
    let (captured, _guard) = log_capture::start();
    let fixture = spawned(Firmware::V5_1, shown, configured).await?;
    let clients = vpn_clients::read_clients(fixture.context()).await?;
    fixture.shutdown().await?;

    let read = format!("{} {clients:?}", serde_json::to_string(&clients)?);
    for whole_key in [&peer_key, &router_key] {
        assert!(
            read.contains(whole_key.as_str()),
            "a public key is read whole"
        );
    }
    assert!(!read.contains(secret.as_str()), "the read carries a secret");
    assert!(
        !captured.text().contains(secret.as_str()),
        "the log carries a secret"
    );
    Ok(())
}

/// Todo 32 and todo 37: a connection lists its peers keyed by their whole public keys, in
/// the order of the keys, whatever order the router answers them in.
#[tokio::test]
async fn the_peers_of_a_connection_are_listed_in_the_order_of_their_keys() -> TestResult {
    let (mut shown, mut configured) = answers()?;
    let row = |key: &str, member: &str| json!({member: key});
    if let Some(tunnel) = shown
        .pointer_mut("/Wireguard0/wireguard")
        .and_then(Value::as_object_mut)
    {
        drop(tunnel.insert(
            "peer".to_owned(),
            json!([
                row("zz-peer-key-2", "public-key"),
                row("aa-peer-key-1", "public-key")
            ]),
        ));
    }
    if let Some(tunnel) = configured
        .pointer_mut("/Wireguard0/wireguard")
        .and_then(Value::as_object_mut)
    {
        drop(tunnel.insert(
            "peer".to_owned(),
            json!([row("mm-peer-key-3", "key"), row("aa-peer-key-1", "key")]),
        ));
    }
    let fixture = spawned(Firmware::V5_1, shown, configured).await?;
    let clients = serde_json::to_value(vpn_clients::read_clients(fixture.context()).await?)?;
    fixture.shutdown().await?;

    let keys: Vec<&String> = peers(&clients, "Wireguard0")?.keys().collect();
    assert_eq!(keys, ["aa-peer-key-1", "mm-peer-key-3", "zz-peer-key-2"]);
    Ok(())
}

/// Todo 32: a peer list of another shape fails the read loudly with its path and no value.
#[tokio::test]
async fn a_peer_list_of_another_shape_is_unreadable_without_its_value() -> TestResult {
    let planted = "planted-peer-7";
    let (shown, mut configured) = answers()?;
    if let Some(tunnel) = configured
        .pointer_mut("/Wireguard0/wireguard")
        .and_then(Value::as_object_mut)
    {
        drop(tunnel.insert("peer".to_owned(), json!(planted)));
    }
    let fixture = spawned(Firmware::V5_1, shown, configured).await?;
    let outcome = vpn_clients::read_clients(fixture.context()).await;
    fixture.shutdown().await?;

    let Err(DomainError::UnreadableAnswer(detail)) = outcome else {
        return Err(format!("expected UnreadableAnswer, got {outcome:?}").into());
    };
    assert_eq!(detail.path, "$.Wireguard0.wireguard.peer");
    assert!(!format!("{detail} {detail:?}").contains(planted));
    Ok(())
}
