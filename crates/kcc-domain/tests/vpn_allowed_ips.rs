//! Removing one allowed address of a WireGuard peer: the negated line the catalog's negative
//! form of `allow-ips` gives, read back by the line's absence.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use kcc_app::workflow::PresencePredicate;
use kcc_catalog::Risk;
use kcc_domain::vpn_clients::{self, VpnClientChange};

use crate::support::{Fixture, PROFILES, TestResult, refused_by_catalog};

/// The connection the tests configure.
const TUNNEL: &str = "Wireguard9";

/// The allowed-address change of `address` and `mask` for the peer `key`, as an addition
/// (`remove` false) or a removal.
fn allowed(key: &str, range: (&str, &str), remove: bool) -> VpnClientChange {
    let (name, public_key) = (TUNNEL.to_owned(), key.to_owned());
    let (address, mask) = (range.0.to_owned(), range.1.to_owned());
    if remove {
        VpnClientChange::WireGuardAllowedIpRemove {
            name,
            public_key,
            address,
            mask,
        }
    } else {
        VpnClientChange::WireGuardAllowedIp {
            name,
            public_key,
            address,
            mask,
        }
    }
}

/// Todo 37: one allowed address of a peer is removed by its own negated line, and the other
/// addresses of the peer stay, on both firmware profiles.
///
/// The line is `no interface <name> wireguard peer <key> allow-ips <address> <mask>`, which
/// the catalog's negative form of `allow-ips` (an optional address and mask) validates and
/// classes destructive; the plan overrides that to `Write`, as for any item of a connection. Its
/// read-back is the peer's row of the router's `interface` configuration, found by the peer's
/// key: the row is listed, and no row of that peer holds the address.
#[tokio::test]
async fn one_allowed_address_is_removed_by_its_own_negated_line() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let key = STANDARD.encode([3_u8; 32]);
        let (kept, dropped) = (
            ("198.51.100.0", "255.255.255.128"),
            ("192.0.2.0", "255.255.255.0"),
        );
        let mut changes = fixture.changes().await?;
        for change in [
            VpnClientChange::Create {
                name: TUNNEL.to_owned(),
            },
            VpnClientChange::WireGuardPeer {
                name: TUNNEL.to_owned(),
                public_key: key.clone(),
            },
            allowed(&key, dropped, false),
            allowed(&key, kept, false),
        ] {
            let operation = vpn_clients::plan_change(fixture.context(), &change).await?;
            drop(
                changes
                    .apply_cli(vpn_clients::change_request(&operation)?)
                    .await?,
            );
        }

        let operation =
            vpn_clients::plan_change(fixture.context(), &allowed(&key, dropped, true)).await?;
        assert_eq!(
            operation.risk,
            Risk::Write,
            "{firmware:?}: one allowed address is removed under Write, like a route"
        );
        let request = vpn_clients::change_request(&operation)?;
        let line = request
            .commands
            .first()
            .ok_or("command missing")?
            .expose_for_send()?;
        assert_eq!(
            line.as_str(),
            format!(
                "no interface {TUNNEL} wireguard peer {key} allow-ips {} {}",
                dropped.0, dropped.1
            ),
            "{firmware:?}"
        );
        assert_eq!(
            request
                .verify
                .iter()
                .map(|spec| spec.predicate)
                .collect::<Vec<_>>(),
            [
                Some(PresencePredicate::Holds),
                Some(PresencePredicate::Lacks)
            ],
            "{firmware:?}: read back from the peer's row, by its key"
        );
        drop(changes.apply_cli(request).await?);

        let clients = vpn_clients::read_clients(fixture.context()).await?;
        let peer = clients
            .iter()
            .find(|client| client.id == TUNNEL)
            .and_then(|client| client.wireguard.as_ref())
            .and_then(|wireguard| wireguard.peers.get(&key))
            .ok_or("the peer")?;
        assert_eq!(
            peer.allowed_ips.as_deref(),
            Some([kept.0.to_owned(), kept.1.to_owned()].as_slice()),
            "{firmware:?}: only the other address stays"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 37: a removal names a real address and a contiguous mask, or the catalog refuses it
/// before anything is sent.
#[tokio::test]
async fn a_removal_of_a_malformed_address_is_refused_before_anything_is_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let key = STANDARD.encode([3_u8; 32]);
        for (address, mask) in [
            ("not-an-address", "255.255.255.0"),
            ("192.0.2.0", "255.0.255.0"),
            ("192.0.2.0", "24"),
        ] {
            let refused =
                vpn_clients::plan_change(fixture.context(), &allowed(&key, (address, mask), true))
                    .await;
            assert!(
                refused_by_catalog(&refused),
                "{firmware:?}: {address} {mask}"
            );
        }
        fixture.shutdown().await?;
    }
    Ok(())
}
