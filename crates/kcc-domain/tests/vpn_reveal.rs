//! The WireGuard private and preshared keys of a connection, read for a caller allowed to
//! see them (todo 40).
//!
//! The ordinary reads keep a key's presence only. The revealed reads carry the value the
//! router reports, held as a secret that `Debug` never prints, in the VPN clients read and
//! in the interface read. A peer the router lists twice, a key of another kind and a key the
//! router does not report show no value.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use core::hash::{BuildHasher as _, Hasher as _};
use std::hash::RandomState;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use kcc_domain::{interfaces, vpn_clients};
use kcc_rci::ObjectName;
use kcc_testkit::{
    FakeRouter, log_capture,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The real-shape `show interface` fixture.
const INTERFACES: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-interface.json");

/// The real-shape `show rc interface` fixture.
const RC_INTERFACES: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-rc-interface.json");

/// A WireGuard-shaped key: 44 characters of Base64 over random bytes made at run time.
fn random_key() -> String {
    let bytes: Vec<u8> = (0_u8..4)
        .flat_map(|round| {
            let mut hasher = RandomState::new().build_hasher();
            hasher.write_u8(round);
            hasher.finish().to_le_bytes()
        })
        .collect();
    STANDARD.encode(bytes)
}

/// The keys planted in the answers.
struct Planted {
    /// The private key of `Wireguard0`.
    private: String,
    /// The preshared key of its peer.
    preshared: String,
    /// The public key of its peer.
    peer: String,
}

impl Planted {
    /// Three fresh random keys.
    fn new() -> Self {
        Self {
            private: random_key(),
            preshared: random_key(),
            peer: random_key(),
        }
    }

    /// The secrets only.
    fn secrets(&self) -> [&str; 2] {
        [&self.private, &self.preshared]
    }
}

/// The real answers of `show interface` and the `interface` configuration node, the peer
/// of `Wireguard0` keyed by `planted.peer` in both, and the private and preshared keys
/// planted in the configuration.
fn answers(planted: &Planted) -> TestResult<(Value, Value)> {
    let mut shown: Value = serde_json::from_str(INTERFACES)?;
    let whole: Value = serde_json::from_str(RC_INTERFACES)?;
    let mut configured = whole.get("interface").cloned().ok_or("no interface node")?;
    for (answer, member) in [(&mut shown, "public-key"), (&mut configured, "key")] {
        let peer = answer
            .pointer_mut("/Wireguard0/wireguard/peer/0")
            .and_then(Value::as_object_mut)
            .ok_or("the first peer")?;
        drop(peer.insert(member.to_owned(), json!(planted.peer)));
    }
    let tunnel = configured
        .pointer_mut("/Wireguard0/wireguard")
        .and_then(Value::as_object_mut)
        .ok_or("the tunnel")?;
    drop(tunnel.insert("private-key".to_owned(), json!(planted.private)));
    let peer = configured
        .pointer_mut("/Wireguard0/wireguard/peer/0")
        .and_then(Value::as_object_mut)
        .ok_or("the configured peer")?;
    drop(peer.insert("preshared-key".to_owned(), json!(planted.preshared)));
    Ok((shown, configured))
}

/// A KN-1811 on `firmware` answering `shown` and the configuration node `configured`.
async fn spawned(firmware: Firmware, answers: (Value, Value)) -> TestResult<Fixture> {
    let (shown, configured) = answers;
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
        .show_fixture("interface", shown)
        .rc_fixture("/interface", configured);
    Fixture::spawn_builder(builder, None).await
}

/// `key` as one segment of a JSON pointer.
fn segment(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// The serialized connection `id` of a VPN clients read.
fn client<'read>(clients: &'read Value, id: &str) -> TestResult<&'read Value> {
    clients
        .as_array()
        .into_iter()
        .flatten()
        .find(|client| client.get("id").and_then(Value::as_str) == Some(id))
        .ok_or_else(|| format!("no connection {id}").into())
}

/// Todo 40: the revealed VPN clients read carries the private key and the preshared key of
/// each peer, and the ordinary read carries neither.
///
/// The keys are planted in the configuration answer of the real shape; the revealed read
/// serializes them in place of their presence markers, on both firmware profiles, and the
/// ordinary read keeps `{"present": true}`. No `Debug` print of either read shows a key.
#[tokio::test]
async fn the_revealed_read_carries_the_keys_and_the_ordinary_read_does_not() -> TestResult {
    for firmware in PROFILES {
        let planted = Planted::new();
        let fixture = spawned(firmware, answers(&planted)?).await?;
        let revealed = vpn_clients::read_clients_revealed(fixture.context()).await?;
        let ordinary = vpn_clients::read_clients(fixture.context()).await?;
        fixture.shutdown().await?;

        let shown = serde_json::to_value(&revealed)?;
        let tunnel = client(&shown, "Wireguard0")?;
        assert_eq!(
            tunnel.pointer("/wireguard/private-key"),
            Some(&json!(planted.private)),
            "{firmware:?}: {tunnel}"
        );
        assert_eq!(
            tunnel.pointer(&format!(
                "/wireguard/peers/{}/preshared-key",
                segment(&planted.peer)
            )),
            Some(&json!(planted.preshared)),
            "{firmware:?}: {tunnel}"
        );
        let hidden = serde_json::to_value(&ordinary)?;
        let plain = client(&hidden, "Wireguard0")?;
        assert_eq!(
            plain.pointer("/wireguard/private-key"),
            Some(&json!({"present": true}))
        );
        for secret in planted.secrets() {
            let printed = format!("{ordinary:?}{hidden}{revealed:?}");
            assert!(
                !printed.contains(secret),
                "{firmware:?}: a key is in a Debug print or the ordinary read"
            );
        }
    }
    Ok(())
}

/// Todo 40: a peer the router lists twice, a key of another kind and a key the router does
/// not report show no value, and the other peers' keys are not taken for them.
///
/// A second row of the same peer holding another preshared key shows neither; a connection
/// whose private key is a number or an object shows no value; a peer without a preshared
/// key reads as not set. The presence markers stay.
#[tokio::test]
async fn an_ambiguous_or_unreported_key_shows_no_value() -> TestResult {
    let planted = Planted::new();
    let other = random_key();
    let (shown, mut configured) = answers(&planted)?;
    let first = configured
        .pointer("/Wireguard0/wireguard/peer/0")
        .cloned()
        .ok_or("a peer")?;
    let mut again = first.clone();
    if let Some(row) = again.as_object_mut() {
        drop(row.insert("preshared-key".to_owned(), json!(other)));
    }
    let rows = configured
        .pointer_mut("/Wireguard0/wireguard/peer")
        .and_then(Value::as_array_mut)
        .ok_or("the peer rows")?;
    rows.push(again);
    let odd = configured
        .pointer_mut("/Wireguard1/wireguard")
        .and_then(Value::as_object_mut)
        .ok_or("a second tunnel")?;
    drop(odd.insert("private-key".to_owned(), json!(7_u8)));
    let bare = configured
        .pointer_mut("/Wireguard2/wireguard/peer/0")
        .and_then(Value::as_object_mut)
        .ok_or("a third tunnel's peer")?;
    drop(bare.remove("preshared-key"));
    let fixture = spawned(Firmware::V5_1, (shown, configured)).await?;
    let revealed = vpn_clients::read_clients_revealed(fixture.context()).await?;
    let interface = interfaces::read_interfaces_revealed(fixture.context()).await?;
    fixture.shutdown().await?;

    let document = serde_json::to_value(&revealed)?;
    let printed = format!("{document}{interface}");
    for secret in [&planted.preshared, &other] {
        assert!(
            !printed.contains(secret.as_str()),
            "a listed-twice peer shows no key"
        );
    }
    assert_eq!(
        interface.pointer("/Wireguard0/wireguard/private-key"),
        Some(&json!(planted.private)),
        "the interface read shows the connection's private key"
    );
    let twice = client(&document, "Wireguard0")?
        .pointer(&format!(
            "/wireguard/peers/{}/preshared-key",
            segment(&planted.peer)
        ))
        .cloned();
    assert_eq!(twice, Some(json!({"present": true})), "{document}");
    assert_eq!(
        client(&document, "Wireguard0")?.pointer("/wireguard/private-key"),
        Some(&json!(planted.private)),
        "the other key of that connection is still shown"
    );
    assert_eq!(
        client(&document, "Wireguard1")?.pointer("/wireguard/private-key"),
        Some(&json!({"present": true})),
        "a key of another kind has no value to show"
    );
    let bare_row = client(&document, "Wireguard2")?
        .pointer("/wireguard/peers")
        .and_then(Value::as_object)
        .and_then(|peers| peers.values().next())
        .and_then(|peer| peer.get("preshared-key"));
    assert_eq!(bare_row, Some(&json!({"present": false})), "{document}");
    Ok(())
}

/// Todo 40: the private key is taken from `show interface` when only that answer holds it.
#[tokio::test]
async fn a_private_key_of_the_status_answer_is_shown() -> TestResult {
    let planted = Planted::new();
    let (mut shown, mut configured) = answers(&planted)?;
    for (answer, pointer) in [
        (&mut shown, "/Wireguard0/wireguard"),
        (&mut configured, "/Wireguard0/wireguard"),
    ] {
        if let Some(members) = answer.pointer_mut(pointer).and_then(Value::as_object_mut) {
            drop(members.remove("private-key"));
        }
    }
    let status = shown
        .pointer_mut("/Wireguard0/wireguard")
        .and_then(Value::as_object_mut)
        .ok_or("the status")?;
    drop(status.insert("private-key".to_owned(), json!(planted.private)));
    let fixture = spawned(Firmware::V5_1, (shown, configured)).await?;
    let revealed = vpn_clients::read_clients_revealed(fixture.context()).await?;
    fixture.shutdown().await?;

    let document = serde_json::to_value(&revealed)?;
    assert_eq!(
        client(&document, "Wireguard0")?.pointer("/wireguard/private-key"),
        Some(&json!(planted.private)),
        "{document}"
    );
    Ok(())
}

/// Todo 40: the revealed interface reads show the connection's private key and its peers'
/// preshared keys and every other secret-named member stays redacted; the ordinary read
/// shows neither key.
///
/// The keys come from the configuration answer, which the interface read alone does not
/// hold, and are written next to the public keys the read already shows, for the whole list
/// and for one connection.
#[tokio::test]
async fn the_revealed_interface_reads_show_the_keys_and_nothing_else() -> TestResult {
    for firmware in PROFILES {
        let planted = Planted::new();
        let (mut shown, configured) = answers(&planted)?;
        for pointer in ["/Wireguard0/wireguard", "/Wireguard0/wireguard/peer/0"] {
            let members = shown
                .pointer_mut(pointer)
                .and_then(Value::as_object_mut)
                .ok_or("a holder of secrets")?;
            drop(members.insert("psk".to_owned(), json!(planted.private)));
            drop(members.insert("obfs-key".to_owned(), json!(planted.preshared)));
        }
        let fixture = spawned(firmware, (shown, configured)).await?;
        let name: ObjectName = "Wireguard0".parse()?;
        let listed = interfaces::read_interfaces_revealed(fixture.context()).await?;
        let one = interfaces::read_interface_revealed(fixture.context(), &name).await?;
        let ordinary = serde_json::to_value(interfaces::read_interfaces(fixture.context()).await?)?;
        fixture.shutdown().await?;

        for (what, tunnel) in [
            ("list", listed.get("Wireguard0").ok_or("Wireguard0")?),
            ("one", &one),
        ] {
            assert_eq!(
                tunnel.pointer("/wireguard/private-key"),
                Some(&json!(planted.private)),
                "{firmware:?} {what}: {tunnel}"
            );
            assert_eq!(
                tunnel.pointer("/wireguard/peer/0/preshared-key"),
                Some(&json!(planted.preshared)),
                "{firmware:?} {what}: {tunnel}"
            );
            assert_eq!(
                tunnel.pointer("/wireguard/peer/0/public-key"),
                Some(&json!(planted.peer)),
                "{firmware:?} {what}"
            );
            for pointer in ["/wireguard/psk", "/wireguard/obfs-key"] {
                assert_eq!(
                    tunnel.pointer(pointer),
                    Some(&json!("<redacted>")),
                    "{firmware:?} {what} {pointer}: another secret stays redacted"
                );
            }
        }
        for secret in planted.secrets() {
            assert!(
                !ordinary.to_string().contains(secret),
                "{firmware:?}: the ordinary read shows a key"
            );
        }
        let kept = ordinary.to_string();
        assert!(
            kept.contains(&planted.peer),
            "{firmware:?}: public keys stay"
        );
    }
    Ok(())
}

/// Todo 40: the key values of a revealed read never reach a log line through kcc's log
/// writer.
///
/// The serialized read, which holds the keys as the values of `private-key` and
/// `preshared-key`, and the read's `Debug` form are logged at TRACE: the writer that masks
/// hides every key, and the writer an operator opened with the reveal setting shows the
/// serialized one, so the masking is what hides it; `Debug` shows no key either way.
#[tokio::test]
async fn the_log_writer_hides_the_keys_of_a_revealed_read() -> TestResult {
    let planted = Planted::new();
    let fixture = spawned(Firmware::V5_1, answers(&planted)?).await?;
    let revealed = vpn_clients::read_clients_revealed(fixture.context()).await?;
    fixture.shutdown().await?;
    let document = serde_json::to_string(&revealed)?;

    let (hidden, guard) = log_capture::start_masked(false);
    tracing::info!(clients = %document, "the revealed read");
    tracing::debug!(?revealed, "the revealed read, debug");
    drop(guard);
    let (opened, unmasked) = log_capture::start_masked(true);
    tracing::info!(clients = %document, "the revealed read");
    tracing::debug!(?revealed, "the revealed read, debug");
    drop(unmasked);

    for secret in planted.secrets() {
        assert!(
            !hidden.text().contains(secret),
            "the masking writer shows a key"
        );
        assert!(
            !format!("{revealed:?}").contains(secret),
            "Debug shows a key"
        );
    }
    assert!(
        opened.text().contains(&planted.private),
        "without the masking the serialized read is in the line with its key"
    );
    Ok(())
}
