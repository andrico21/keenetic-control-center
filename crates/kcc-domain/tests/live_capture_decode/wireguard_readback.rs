//! The read-back of a WireGuard change against the replayed capture.
//!
//! The replay is static: whatever is written, the router answers the captured rows again.
//! A change that the router did not make must therefore end as a failed verification. The
//! captured names, keys and addresses stay in memory: every message counts only.

use core::net::Ipv4Addr;

use kcc_app::workflow::WorkflowError;
use kcc_domain::vpn_clients::{self, VpnClientChange};
use kcc_testkit::capture::replay::Replay;

use crate::{
    capture::{self, TestResult},
    support::Fixture,
};

/// Todo 37: removing any captured allowed address, whether or not its peer is named, never
/// reads as done while the router still shows the address.
///
/// Four of the five captured addresses sit under named peers, which the running
/// configuration writes as `wireguard peer <key> !<name>`.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_allowed_address_removals_are_read_back_from_the_rows() -> TestResult {
    let Some(directory) = capture::directory()? else {
        return Ok(());
    };
    let fixture = Fixture::spawn_builder(Replay::load(&directory)?.builder()?, None).await?;
    let clients = vpn_clients::read_clients(fixture.context()).await?;
    let (mut rows, mut refused, mut reported_done) = (0_usize, 0_usize, 0_usize);
    for client in &clients {
        let Some(wireguard) = &client.wireguard else {
            continue;
        };
        for (key, peer) in &wireguard.peers {
            let held = peer.allowed_ips.as_deref().unwrap_or_default();
            let (pairs, _) = held.as_chunks::<2>();
            // kcc writes IPv4 allowed ranges only; a 5.2 peer also lists IPv6 ones.
            for [address, mask] in pairs
                .iter()
                .filter(|[address, _]| address.parse::<Ipv4Addr>().is_ok())
            {
                rows = rows.saturating_add(1);
                let removal = VpnClientChange::WireGuardAllowedIpRemove {
                    name: client.id.clone(),
                    public_key: key.clone(),
                    address: address.clone(),
                    mask: mask.clone(),
                };
                let plan = vpn_clients::plan_change(fixture.context(), &removal).await?;
                let mut changes = fixture.changes().await?;
                match changes.apply_cli(vpn_clients::change_request(&plan)?).await {
                    Err(WorkflowError::VerificationFailed { field: _ }) => {
                        refused = refused.saturating_add(1);
                    }
                    Ok(_) => reported_done = reported_done.saturating_add(1),
                    Err(error) => {
                        return Err(format!("removal {rows} failed otherwise: {error}").into());
                    }
                }
            }
        }
    }
    fixture.shutdown().await?;
    if rows > 0 && rows == refused {
        Ok(())
    } else {
        Err(format!(
            "allowed addresses, removals refused, removals reported done: {rows}, {refused}, {reported_done}"
        )
        .into())
    }
}
