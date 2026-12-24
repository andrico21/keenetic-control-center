//! The readers of `show interface` and `show rc interface`, the VPN client reads and the
//! plan of a VPN page change, on the replayed capture.

use core::net::Ipv4Addr;

use kcc_domain::{
    DomainError, RouterCtx, interfaces,
    vpn_clients::{self, VpnClientChange, VpnClientType},
    wan,
};
use kcc_rci::ObjectName;

use crate::{capture::TestResult, decodes};

/// Todo 32 and todo 37: every WireGuard connection lists its peers by their whole public
/// keys, each with its state and handshake from `show interface` and its allowed addresses
/// from `show rc interface`.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_vpn_clients() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let clients = vpn_clients::read_clients(router)
            .await
            .map_err(|error| error.to_string())?;
        let tunnels: Vec<_> = clients
            .iter()
            .filter(|client| client.client_type == VpnClientType::WireGuard)
            .filter_map(|client| client.wireguard.as_ref())
            .collect();
        let peers: Vec<_> = tunnels.iter().flat_map(|tunnel| tunnel.peers.iter()).collect();
        let complete = peers
            .iter()
            .filter(|(key, peer)| {
                !key.is_empty()
                    && peer.public_key.as_deref() == Some(key.as_str())
                    && peer.enabled.is_some()
                    && peer.last_handshake.is_some()
                    && peer.allowed_ips.as_ref().is_some_and(|ranges| !ranges.is_empty())
            })
            .count();
        let bare = tunnels.iter().filter(|tunnel| tunnel.peers.is_empty()).count();
        if tunnels.is_empty() || bare > 0 || complete != peers.len() {
            return Err(format!(
                "WireGuard connections, without peers, peers, complete peers: {}, {bare}, {}, {complete}",
                tunnels.len(),
                peers.len()
            ));
        }
        Ok(clients)
    })
    .await
}

/// Todo 37: removing each allowed address the capture's peers hold is planned.
///
/// Each removal is validated against the catalog and never sent; the capture holds IPv4
/// addresses with dotted masks only, so every one of them must plan.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_vpn_allowed_removal_plan() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let clients = vpn_clients::read_clients(router).await?;
        let mut planned = 0_usize;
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
                    let change = VpnClientChange::WireGuardAllowedIpRemove {
                        name: client.id.clone(),
                        public_key: key.clone(),
                        address: address.clone(),
                        mask: mask.clone(),
                    };
                    drop(vpn_clients::plan_change(router, &change).await?);
                    planned = planned.saturating_add(1);
                }
            }
        }
        if planned == 0 {
            return Err(DomainError::InvalidResponse);
        }
        Ok(planned)
    })
    .await
}

/// Todo 32: enabling and disabling each WireGuard connection is planned; the plan reads
/// the interfaces and the bridge membership of `show rc interface` first.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_vpn_enable_plan() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let clients = vpn_clients::read_clients(router).await?;
        let mut planned = 0_usize;
        for client in clients
            .iter()
            .filter(|client| client.client_type == VpnClientType::WireGuard)
        {
            for enabled in [true, false] {
                let change = VpnClientChange::Enabled {
                    name: client.id.clone(),
                    enabled,
                };
                drop(vpn_clients::plan_change(router, &change).await?);
                planned = planned.saturating_add(1);
            }
        }
        if planned == 0 {
            return Err(DomainError::InvalidResponse);
        }
        Ok(planned)
    })
    .await
}

/// Todo 32: every interface of the capture reads alone and gets a management verdict (the
/// bridge membership of `show rc interface` included), and the WAN read lists a connection.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_interface_readers() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let listed = interfaces::read_interfaces(router).await?;
        for name in listed.keys() {
            let object = ObjectName::try_from(name.clone())
                .map_err(|_error| DomainError::InvalidResponse)?;
            drop(interfaces::read_interface(router, &object).await?);
            let _verdict = interfaces::detect_management(router, &object).await?;
        }
        if wan::read_connections(router).await?.is_empty() {
            return Err(DomainError::InvalidResponse);
        }
        Ok(listed.len())
    })
    .await
}

/// The PPPoE connections of the capture are read with the Host-Uniq tag each sets: a connection
/// the capture lists is read, and one whose configuration holds no tag has none.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_wan_host_uniq() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let rows = wan::host_uniq::read(router).await?;
        if rows.is_empty() {
            return Err(DomainError::InvalidResponse);
        }
        Ok(rows.len())
    })
    .await
}

/// The Internet connections of the capture are read with their connection type.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_wan_on_demand() -> TestResult {
    decodes(async |router: &RouterCtx| {
        let rows = wan::on_demand::read(router).await?;
        if rows.is_empty() {
            return Err(DomainError::InvalidResponse);
        }
        Ok(rows.len())
    })
    .await
}
