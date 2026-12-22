//! The WireGuard VPN server of KeeneticOS 5.2: each server interface's listen port and the
//! routing mode of its client peers.
//!
//! A server is an interface the router binds with `wireguard-server interface`. Its listen port
//! and its peers come from the interface's own status and configuration (the same reads the VPN
//! client list makes), so a peer's key is whole and no private or preshared key is read.
//!
//! The 5.2 routing mode of a client has no command of its own in the catalog: kcc derives it from
//! the IPv4 default range among the peer's allowed ranges. A peer with that range routes all
//! traffic; a peer without it routes the local and custom networks only. Only the exact default
//! (address `0.0.0.0`, mask `0.0.0.0`) counts: a range that merely starts at `0.0.0.0` (a mask of
//! `255.0.0.0`) and the two halves of the address space (`0.0.0.0/1` with `128.0.0.0/1`) are
//! ordinary ranges, so such a peer reads as local and custom networks. kcc writes IPv4 ranges
//! only (an IPv6 range is refused before a request), so IPv6 ranges are listed by the router and
//! never touched here. That derivation is assumed, not captured.

use alloc::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::vpn_clients::{VpnClientStatus, VpnClientType};

/// The IPv4 default range as the router writes it.
pub(super) const DEFAULT_V4: (&str, &str) = ("0.0.0.0", "0.0.0.0");

/// How a client peer's traffic is routed.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PeerRouting {
    /// All traffic goes through the peer: it has a default range.
    AllTraffic,
    /// Only the local and the custom networks go through the peer.
    LocalAndCustom,
}

/// One client peer of a WireGuard server.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct WireGuardServerPeer {
    /// The peer's whole public key.
    pub public_key: String,
    /// The peer's comment or description.
    pub name: Option<String>,
    /// Whether the peer is enabled.
    pub enabled: Option<bool>,
    /// How the peer's traffic is routed.
    pub routing: PeerRouting,
}

/// A WireGuard server interface with its listen port and client peers.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct WireGuardServer {
    /// The interface the server is bound to.
    pub interface: String,
    /// The UDP listen port, when the router reports one.
    pub listen_port: Option<u16>,
    /// The client peers, in the order of their public keys.
    pub peers: Vec<WireGuardServerPeer>,
}

/// The name of one `wireguard-server interface` row: the row is an object with `interface`, or
/// the name itself.
pub(super) fn bound_name(row: &Value) -> Option<&str> {
    row.get("interface").unwrap_or(row).as_str()
}

/// The servers the bound `rows` name that are WireGuard interfaces of `clients`.
pub(super) fn servers(rows: &[Value], clients: &[VpnClientStatus]) -> Vec<WireGuardServer> {
    let wireguard: BTreeMap<&str, _> = clients
        .iter()
        .filter(|client| client.client_type == VpnClientType::WireGuard)
        .filter_map(|client| Some((client.id.as_str(), client.wireguard.as_ref()?)))
        .collect();
    rows.iter()
        .filter_map(bound_name)
        .filter_map(|name| {
            let status = wireguard.get(name)?;
            Some(WireGuardServer {
                interface: name.to_owned(),
                listen_port: status
                    .listen_port
                    .as_deref()
                    .and_then(|port| port.parse().ok()),
                peers: status
                    .peers
                    .values()
                    .filter_map(|peer| {
                        let ranges: Vec<&str> = peer
                            .allowed_ips
                            .iter()
                            .flatten()
                            .map(String::as_str)
                            .collect();
                        let all_traffic = ranges
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .any(|pair| *pair == <[&str; 2]>::from(DEFAULT_V4));
                        Some(WireGuardServerPeer {
                            public_key: peer.public_key.clone()?,
                            name: peer.comment.clone().or_else(|| peer.description.clone()),
                            enabled: peer.enabled,
                            routing: if all_traffic {
                                PeerRouting::AllTraffic
                            } else {
                                PeerRouting::LocalAndCustom
                            },
                        })
                    })
                    .collect(),
            })
        })
        .collect()
}

/// One change of a WireGuard server.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum WireGuardServerChange {
    /// Set the UDP listen port of the server `interface`.
    ListenPort {
        /// The server interface, in the router's spelling.
        interface: String,
        /// The port, 1 to 65535.
        port: u16,
    },
    /// Set how the client peer `public_key` of the server `interface` is routed.
    PeerRouting {
        /// The server interface, in the router's spelling.
        interface: String,
        /// The peer's whole public key.
        public_key: String,
        /// The routing mode to set.
        routing: PeerRouting,
    },
}
