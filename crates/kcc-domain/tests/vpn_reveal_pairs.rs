//! Each WireGuard key of a revealed read sits under its own connection and its own peer
//! (todo 40).
//!
//! Two connections with two peers each, whose public keys share 38 characters and whose
//! keys are all different, are read through the revealed VPN clients read and the revealed
//! interface reads. A key under the wrong peer or the wrong connection, or the private key
//! of the status answer, would be a disclosure to the wrong target.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "vpn_reveal_pairs/placed.rs"]
mod placed;
#[path = "vpn_reveal_pairs/planted.rs"]
mod planted;
mod support;

use kcc_domain::{interfaces, vpn_clients};
use kcc_rci::ObjectName;
use kcc_testkit::{
    FakeRouter,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::{
    placed::{assert_clients, assert_interface, assert_interfaces},
    planted::Planted,
    support::{Fixture, PROFILES, TestResult},
};

/// A KN-1811 on `firmware` answering the planted `shown` and `configured` nodes.
async fn spawned(firmware: Firmware, answers: (Value, Value)) -> TestResult<Fixture> {
    let (shown, configured) = answers;
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
        .show_fixture("interface", shown)
        .rc_fixture("/interface", configured);
    Fixture::spawn_builder(builder, None).await
}

/// Todo 40: every key of the revealed reads is under its own connection and peer.
///
/// The VPN clients read, the interface list and the read of each one interface (the second
/// connection included) place every private and preshared key at the member of its own
/// connection and peer, show no key of a connection the read was not about, and never show
/// the private key of the status answer; both firmware profiles.
#[tokio::test]
async fn every_key_sits_under_its_own_connection_and_peer() -> TestResult {
    for firmware in PROFILES {
        let planted = Planted::new();
        let fixture = spawned(firmware, planted.answers()?).await?;
        let clients =
            serde_json::to_value(vpn_clients::read_clients_revealed(fixture.context()).await?)?;
        let list = interfaces::read_interfaces_revealed(fixture.context()).await?;
        let mut singles = Vec::new();
        for connection in &planted.connections {
            let name: ObjectName = connection.name.parse()?;
            singles.push(interfaces::read_interface_revealed(fixture.context(), &name).await?);
        }
        fixture.shutdown().await?;

        assert_clients(&clients, &planted, &[0, 1]);
        assert_interfaces(&list, &planted, &[0, 1]);
        for (index, single) in singles.iter().enumerate() {
            assert_interface(single, &planted, index);
        }
    }
    Ok(())
}

/// Todo 40: a private key of the status answer never replaces the configuration's.
///
/// The configuration answer holds the connection's private key as an object, so the router
/// has a key and nothing to show, while the status answer holds one as text: no read shows
/// the status one, the clients read says only that a key is present, and the other
/// connection's key is still shown.
#[tokio::test]
async fn a_status_private_key_never_replaces_the_configurations() -> TestResult {
    let planted = Planted::new();
    let (shown, mut configured) = planted.answers()?;
    let odd = configured
        .pointer_mut("/Wireguard0/wireguard")
        .and_then(Value::as_object_mut)
        .ok_or("the first connection")?;
    drop(odd.insert("private-key".to_owned(), json!({"unreadable": true})));
    let fixture = spawned(Firmware::V5_1, (shown, configured)).await?;
    let clients =
        serde_json::to_value(vpn_clients::read_clients_revealed(fixture.context()).await?)?;
    let list = interfaces::read_interfaces_revealed(fixture.context()).await?;
    fixture.shutdown().await?;

    let [first, second] = &planted.connections;
    let printed = format!("{clients}{list}");
    assert!(
        !printed.contains(&first.status_private),
        "the status answer's private key is shown"
    );
    assert!(!printed.contains(&first.private), "nothing to show");
    assert_eq!(
        clients
            .as_array()
            .into_iter()
            .flatten()
            .find(|client| client.get("id") == Some(&json!(first.name)))
            .and_then(|client| client.pointer("/wireguard/private-key")),
        Some(&json!({"present": true})),
        "{first_name}: a key the router has and cannot show",
        first_name = first.name
    );
    assert!(
        printed.contains(&second.private),
        "the other connection's own key is shown"
    );
    Ok(())
}
