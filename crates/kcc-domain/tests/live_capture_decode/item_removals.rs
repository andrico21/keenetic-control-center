//! The removals of todo 36 planned on the replayed capture.
//!
//! Every captured static lease, DHCP pool, schedule, WireGuard peer and port forward (every
//! form) is named by the key the router lists it with. The captured names stay in memory:
//! every message names a step and counts only.

use kcc_domain::{
    DomainError, RouterCtx, dhcp,
    nat::{
        change,
        model::{ConfiguredRule, ForwardTarget, PortForward, Protocol},
        read,
    },
    schedules,
    vpn_clients::{self, VpnClientChange},
};
use kcc_testkit::{capture::replay::Replay, model::Firmware};

use crate::{
    capture::{self, TestResult},
    decodes, decodes_text,
    support::Fixture,
};

/// The port forward the configured row `row` names, in whatever form the router keeps it.
fn forward(row: &ConfiguredRule) -> Option<PortForward> {
    let mut rule = PortForward::to_address(Protocol::Tcp, "", 0, "");
    rule.protocol = match row.protocol.as_deref() {
        Some("tcp") => Some(Protocol::Tcp),
        Some("udp") => Some(Protocol::Udp),
        Some("tcpudp") => Some(Protocol::TcpUdp),
        Some("icmp") => Some(Protocol::Icmp),
        Some("gre") => Some(Protocol::Gre),
        Some("ipip") => Some(Protocol::IpIp),
        Some(_) | None => None,
    };
    match (&row.interface, &row.address, &row.mask) {
        (Some(interface), _, _) => rule.interface.clone_from(interface),
        (None, Some(address), Some(mask)) => rule.network = Some((address.clone(), mask.clone())),
        (None, _, _) => return None,
    }
    rule.port = row.port;
    rule.end_port = row.end_port;
    rule.to_port = row.to_port;
    rule.target = match (&row.to_address, &row.to_host, &row.to_interface) {
        (Some(address), _, _) => ForwardTarget::Address(address.clone()),
        (None, Some(host), _) => ForwardTarget::Host(host.clone()),
        (None, None, Some(interface)) => ForwardTarget::Interface(interface.clone()),
        (None, None, None) => return None,
    };
    Some(rule)
}

/// Todo 36: every captured static lease plans its removal by its MAC address.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_static_lease_removals() -> TestResult {
    decodes(async |router: &RouterCtx| -> TestResult<usize> {
        let leases = dhcp::read_static_leases(router).await?;
        let mut planned = 0_usize;
        for lease in &leases {
            let mac = lease
                .mac
                .as_deref()
                .ok_or("a lease without a MAC address")?;
            drop(dhcp::plan_remove_static_lease(router, mac.parse()?).await?);
            planned = planned.saturating_add(1);
        }
        if planned == leases.len() && planned > 0 {
            Ok(planned)
        } else {
            Err(format!("leases, planned: {}, {planned}", leases.len()).into())
        }
    })
    .await
}

/// Todo 36: every captured pool plans its removal, or is refused as the only pool serving a
/// static lease.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_pool_removals() -> TestResult {
    decodes_text(async |router: &RouterCtx| -> TestResult<usize> {
        let pools = dhcp::read_pools(router).await?;
        let (mut planned, mut in_use) = (0_usize, 0_usize);
        for pool in &pools {
            let name = pool.name.as_deref().ok_or("a pool without a name")?;
            match dhcp::plan_remove_pool(router, name).await {
                Ok(_operation) => planned = planned.saturating_add(1),
                Err(DomainError::DhcpPoolInUse) => in_use = in_use.saturating_add(1),
                Err(error) => return Err(format!("a pool refused: {error}").into()),
            }
        }
        if planned.saturating_add(in_use) == pools.len() && !pools.is_empty() {
            Ok(pools.len())
        } else {
            Err(format!(
                "pools, planned, in use: {}, {planned}, {in_use}",
                pools.len()
            )
            .into())
        }
    })
    .await
}

/// Todo 36: every captured schedule plans its removal, or is refused as in use.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_schedule_removals() -> TestResult {
    decodes(async |router: &RouterCtx| -> TestResult<usize> {
        let listed = schedules::read_schedules(router).await?;
        let (mut planned, mut in_use) = (0_usize, 0_usize);
        for schedule in &listed {
            let name = schedule
                .name
                .as_deref()
                .ok_or("a schedule without a name")?;
            match schedules::plan_remove(router, name).await {
                Ok(_operation) => planned = planned.saturating_add(1),
                Err(DomainError::ScheduleInUse) => in_use = in_use.saturating_add(1),
                Err(error) => return Err(format!("a schedule refused: {error}").into()),
            }
        }
        if planned.saturating_add(in_use) == listed.len() && !listed.is_empty() {
            Ok(listed.len())
        } else {
            Err(format!(
                "schedules, planned, in use: {}, {planned}, {in_use}",
                listed.len()
            )
            .into())
        }
    })
    .await
}

/// Todo 36: every peer of every captured WireGuard connection plans its removal by its key.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_wireguard_peer_removals() -> TestResult {
    decodes(async |router: &RouterCtx| -> TestResult<usize> {
        let clients = vpn_clients::read_clients(router).await?;
        let (mut peers, mut planned) = (0_usize, 0_usize);
        for client in &clients {
            for key in client
                .wireguard
                .iter()
                .flat_map(|wireguard| wireguard.peers.keys())
            {
                peers = peers.saturating_add(1);
                let removal = VpnClientChange::RemoveWireGuardPeer {
                    name: client.id.clone(),
                    public_key: key.clone(),
                };
                drop(vpn_clients::plan_change(router, &removal).await?);
                planned = planned.saturating_add(1);
            }
        }
        if peers == planned && peers > 0 {
            Ok(peers)
        } else {
            Err(format!("peers, planned: {peers}, {planned}").into())
        }
    })
    .await
}

/// Todo 36: every captured port forward, whatever its form, plans its removal.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_forward_removals() -> TestResult {
    decodes(async |router: &RouterCtx| -> TestResult<usize> {
        let rows = read::running_forwards(router).await?;
        let mut planned = 0_usize;
        for row in &rows {
            let rule = forward(row).ok_or("a forward no rule names")?;
            drop(change::plan_remove_forward(router, &rule)?);
            planned = planned.saturating_add(1);
        }
        if planned == rows.len() && planned > 0 {
            Ok(planned)
        } else {
            Err(format!("forwards, planned: {}, {planned}", rows.len()).into())
        }
    })
    .await
}

/// Todo 36 (NAT-1): every captured port forward, configured on a router that holds exactly those
/// rows, is removed alone: the removal takes its own row and no other.
///
/// The router is the library fake, which removes a forward by the words of the `no` line.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_forward_removals_apply_alone() -> TestResult {
    let Some(directory) = capture::directory()? else {
        return Ok(());
    };
    let (router, handle) = capture::spawn(&Replay::load(&directory)?).await?;
    let read = read::running_forwards(&router).await;
    handle.shutdown().await?;
    let rows = read.map_err(|error| format!("the captured answer did not decode: {error}"))?;
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    for row in &rows {
        let line = format!("ip static {}", row.words().join(" "));
        if !fixture.handle().configure(&line) {
            return Err("a captured forward did not configure".into());
        }
    }
    let mut changes = fixture.changes().await?;
    let mut removed = 0_usize;
    for row in &rows {
        let rule = forward(row).ok_or("a forward no rule names")?;
        let before = read::running_forwards(fixture.context()).await?.len();
        let plan = change::plan_remove_forward(fixture.context(), &rule)?;
        drop(change::apply(&mut changes, fixture.context(), &plan).await?);
        let after = read::running_forwards(fixture.context()).await?.len();
        if after.saturating_add(1) != before {
            return Err(format!("forwards before and after a removal: {before}, {after}").into());
        }
        removed = removed.saturating_add(1);
    }
    drop(changes);
    fixture.shutdown().await?;
    tracing::info!(
        forwards = rows.len(),
        removed,
        "captured forwards removed alone"
    );
    if removed == rows.len() && removed > 0 {
        Ok(())
    } else {
        Err(format!("forwards, removed alone: {}, {removed}", rows.len()).into())
    }
}
