//! The read-back of a WireGuard peer change: the peer's row in the router's `interface`
//! configuration, found by its whole key, never the running-configuration text.
//!
//! The router writes a named peer as `wireguard peer <key> !<name>` and an endpoint as the
//! one token `endpoint <host>:<port>`. The fake serves that text unchanged, whatever is
//! written, and answers the structured rows from its live configuration.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "vpn_peer_readback/rows.rs"]
mod rows;
mod support;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use kcc_app::workflow::WorkflowError;
use kcc_domain::vpn_clients::{self, VpnClientChange};
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::support::{Fixture, PROFILES, TestResult};

/// The connection the tests configure.
const TUNNEL: &str = "Wireguard9";

/// The address the peer holds first.
const FIRST: (&str, &str) = ("192.0.2.0", "255.255.255.0");

/// The address the peer holds second.
const SECOND: (&str, &str) = ("198.51.100.0", "255.255.255.128");

/// The peer's whole public key, made at run time.
fn key() -> String {
    STANDARD.encode([5_u8; 32])
}

/// The running configuration as a real router writes it: the peer is named, nested below
/// its connection, and its endpoint is one token.
fn running_text() -> String {
    format!(
        "interface {TUNNEL}\n wireguard listen-port 51820\n wireguard peer {} !host-1\n  \
         endpoint 198.51.100.7:51820\n  keepalive-interval 25\n  allow-ips {} {}\n  allow-ips {} {}\n up\n",
        key(),
        FIRST.0,
        FIRST.1,
        SECOND.0,
        SECOND.1
    )
}

/// A fixture whose router configures the named peer and serves [`running_text`].
async fn named_peer(firmware: Firmware, noop: bool) -> TestResult<Fixture> {
    let mut faults =
        FaultInjection::default().config_answers_text("running-config.txt", running_text());
    if noop {
        faults = faults.silent_noop_path("parse");
    }
    let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
    for line in [
        format!("interface {TUNNEL}"),
        format!("interface {TUNNEL} wireguard peer {}", key()),
        format!("interface {TUNNEL} wireguard peer {} comment host-1", key()),
        format!(
            "interface {TUNNEL} wireguard peer {} endpoint 198.51.100.7 51820",
            key()
        ),
        format!(
            "interface {TUNNEL} wireguard peer {} keepalive-interval 25",
            key()
        ),
        format!(
            "interface {TUNNEL} wireguard peer {} allow-ips {} {}",
            key(),
            FIRST.0,
            FIRST.1
        ),
        format!(
            "interface {TUNNEL} wireguard peer {} allow-ips {} {}",
            key(),
            SECOND.0,
            SECOND.1
        ),
    ] {
        assert!(fixture.handle().configure(&line), "{line}");
    }
    Ok(fixture)
}

/// The change that removes one allowed address of the peer.
fn removal(range: (&str, &str)) -> VpnClientChange {
    VpnClientChange::WireGuardAllowedIpRemove {
        name: TUNNEL.to_owned(),
        public_key: key(),
        address: range.0.to_owned(),
        mask: range.1.to_owned(),
    }
}

/// The allowed addresses (each address followed by its mask) the router lists for the peer.
async fn allowed(fixture: &Fixture) -> TestResult<Vec<String>> {
    let clients = vpn_clients::read_clients(fixture.context()).await?;
    Ok(clients
        .iter()
        .find(|client| client.id == TUNNEL)
        .and_then(|client| client.wireguard.as_ref())
        .and_then(|wireguard| wireguard.peers.get(&key()))
        .and_then(|peer| peer.allowed_ips.clone())
        .ok_or("the peer")?)
}

/// Todo 37: a removal that the router acknowledges and ignores is not reported done, on a
/// named peer whose running configuration the old read-back could not match.
#[tokio::test]
async fn a_removal_the_router_ignores_is_not_done() -> TestResult {
    for firmware in PROFILES {
        let fixture = named_peer(firmware, true).await?;
        let mut changes = fixture.changes().await?;
        let plan = vpn_clients::plan_change(fixture.context(), &removal(FIRST)).await?;

        let outcome = changes.apply_cli(vpn_clients::change_request(&plan)?).await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        assert_eq!(allowed(&fixture).await?.len(), 4, "{firmware:?}: both stay");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 37: the same removal, made by the router, is done and the other address stays.
#[tokio::test]
async fn a_removal_the_router_makes_is_done() -> TestResult {
    for firmware in PROFILES {
        let fixture = named_peer(firmware, false).await?;
        let mut changes = fixture.changes().await?;
        let plan = vpn_clients::plan_change(fixture.context(), &removal(FIRST)).await?;

        drop(
            changes
                .apply_cli(vpn_clients::change_request(&plan)?)
                .await?,
        );

        assert_eq!(
            allowed(&fixture).await?,
            [SECOND.0.to_owned(), SECOND.1.to_owned()],
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 37: an addition, an endpoint and a keepalive made on a named peer are done, though the
/// router writes the endpoint as one token.
#[tokio::test]
async fn an_addition_an_endpoint_and_a_keepalive_on_a_named_peer_are_done() -> TestResult {
    for firmware in PROFILES {
        let fixture = named_peer(firmware, false).await?;
        let mut changes = fixture.changes().await?;
        for change in [
            VpnClientChange::WireGuardAllowedIp {
                name: TUNNEL.to_owned(),
                public_key: key(),
                address: "203.0.113.0".to_owned(),
                mask: "255.255.255.0".to_owned(),
            },
            VpnClientChange::WireGuardEndpoint {
                name: TUNNEL.to_owned(),
                public_key: key(),
                address: "198.51.100.8".to_owned(),
                port: 51821,
            },
            VpnClientChange::WireGuardKeepalive {
                name: TUNNEL.to_owned(),
                public_key: key(),
                seconds: 30,
            },
        ] {
            let plan = vpn_clients::plan_change(fixture.context(), &change).await?;
            drop(
                changes
                    .apply_cli(vpn_clients::change_request(&plan)?)
                    .await?,
            );
        }

        let added = allowed(&fixture).await?;
        assert!(
            added
                .windows(2)
                .any(|pair| pair == ["203.0.113.0", "255.255.255.0"]),
            "{firmware:?}: {added:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 37: an addition, an endpoint and a keepalive that the router ignores are not done.
#[tokio::test]
async fn a_change_the_router_ignores_on_a_named_peer_is_not_done() -> TestResult {
    for firmware in PROFILES {
        let fixture = named_peer(firmware, true).await?;
        let mut changes = fixture.changes().await?;
        for change in [
            VpnClientChange::WireGuardAllowedIp {
                name: TUNNEL.to_owned(),
                public_key: key(),
                address: "203.0.113.0".to_owned(),
                mask: "255.255.255.0".to_owned(),
            },
            VpnClientChange::WireGuardEndpoint {
                name: TUNNEL.to_owned(),
                public_key: key(),
                address: "198.51.100.8".to_owned(),
                port: 51821,
            },
            VpnClientChange::WireGuardKeepalive {
                name: TUNNEL.to_owned(),
                public_key: key(),
                seconds: 30,
            },
        ] {
            let plan = vpn_clients::plan_change(fixture.context(), &change).await?;
            let outcome = changes.apply_cli(vpn_clients::change_request(&plan)?).await;
            assert!(
                matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                "{firmware:?}: {change:?}: {outcome:?}"
            );
        }
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
