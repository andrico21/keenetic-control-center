//! WireGuard connections as a 5.1.10 router reports them.
//!
//! The status is under `show interface <name>.wireguard` and the configuration under the
//! `interface` node's `<name>.wireguard`, each with its `peer` list; peers are joined by
//! their public key.
//!
//! Only the members kcc shows are read. A secret member (a private or preshared key) is
//! read as present or absent and its value is dropped while decoding.

use alloc::collections::BTreeMap;

use serde::{Deserialize, de::IgnoredAny};
use serde_json::Value;

use super::{SecretPresence, WireGuardPeerStatus, WireGuardStatus, wireguard_status::PublicKey};
use crate::{Result, decode, lenient};

/// One `show interface` entry: its WireGuard status, when it has one.
#[derive(Deserialize)]
struct Shown {
    /// The connection's status.
    #[serde(default)]
    wireguard: Option<ShownTunnel>,
}

/// The status of one WireGuard connection.
#[derive(Deserialize)]
pub(super) struct ShownTunnel {
    /// The router's public key.
    #[serde(default, rename = "public-key", deserialize_with = "lenient::opt_text")]
    public_key: Option<String>,
    /// The listen port.
    #[serde(
        default,
        rename = "listen-port",
        deserialize_with = "lenient::opt_text"
    )]
    listen_port: Option<String>,
    /// The connection's status word.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    status: Option<String>,
    /// A private key, never kept.
    #[serde(default, rename = "private-key")]
    private_key: Option<IgnoredAny>,
    /// The peers.
    #[serde(default, deserialize_with = "lenient::lists::one_or_many")]
    peer: Vec<ShownPeer>,
}

/// The status of one peer.
#[derive(Deserialize)]
struct ShownPeer {
    /// The peer's public key.
    #[serde(rename = "public-key", deserialize_with = "lenient::text")]
    public_key: String,
    /// Description.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    description: Option<String>,
    /// Whether the peer is enabled.
    #[serde(default, deserialize_with = "lenient::opt_boolean")]
    enabled: Option<bool>,
    /// Whether the peer is online.
    #[serde(default, deserialize_with = "lenient::opt_boolean")]
    online: Option<bool>,
    /// Seconds since the last handshake.
    #[serde(
        default,
        rename = "last-handshake",
        deserialize_with = "lenient::opt_number"
    )]
    last_handshake: Option<u64>,
    /// Bytes received.
    #[serde(default, deserialize_with = "lenient::opt_number")]
    rxbytes: Option<u64>,
    /// Bytes sent.
    #[serde(default, deserialize_with = "lenient::opt_number")]
    txbytes: Option<u64>,
    /// The address the peer was last seen at.
    #[serde(
        default,
        rename = "remote-endpoint-address",
        deserialize_with = "lenient::opt_text"
    )]
    remote_address: Option<String>,
    /// The port the peer was last seen at.
    #[serde(
        default,
        rename = "remote-port",
        deserialize_with = "lenient::opt_number"
    )]
    remote_port: Option<u64>,
    /// The router's address towards the peer.
    #[serde(
        default,
        rename = "local-endpoint-address",
        deserialize_with = "lenient::opt_text"
    )]
    local_address: Option<String>,
    /// The router's port towards the peer.
    #[serde(
        default,
        rename = "local-port",
        deserialize_with = "lenient::opt_number"
    )]
    local_port: Option<u64>,
    /// The interface the peer is reached through.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    via: Option<String>,
    /// The firewall mark.
    #[serde(default, deserialize_with = "lenient::opt_number")]
    fwmark: Option<u64>,
}

/// One entry of the `interface` configuration node: its WireGuard settings, if any.
#[derive(Deserialize)]
struct Configured {
    /// The connection's settings.
    #[serde(default)]
    wireguard: Option<ConfiguredTunnel>,
}

/// The settings of one WireGuard connection.
#[derive(Deserialize)]
pub(super) struct ConfiguredTunnel {
    /// A private key, never kept.
    #[serde(default, rename = "private-key")]
    private_key: Option<IgnoredAny>,
    /// The peers.
    #[serde(default, deserialize_with = "lenient::lists::one_or_many")]
    peer: Vec<ConfiguredPeer>,
}

/// The settings of one peer.
#[derive(Deserialize)]
struct ConfiguredPeer {
    /// The peer's public key.
    #[serde(deserialize_with = "lenient::text")]
    key: String,
    /// Comment.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    comment: Option<String>,
    /// The endpoint, `address:port` as configured.
    #[serde(default)]
    endpoint: Option<Endpoint>,
    /// Allowed addresses.
    #[serde(
        default,
        rename = "allow-ips",
        deserialize_with = "lenient::lists::one_or_many"
    )]
    allow_ips: Vec<AllowedIp>,
    /// Keepalive.
    #[serde(default, rename = "keepalive-interval")]
    keepalive: Option<Keepalive>,
    /// A preshared key, never kept.
    #[serde(default, rename = "preshared-key")]
    preshared_key: Option<IgnoredAny>,
}

/// A configured endpoint.
#[derive(Deserialize)]
struct Endpoint {
    /// `address:port`.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    address: Option<String>,
}

/// One allowed range.
#[derive(Deserialize)]
struct AllowedIp {
    /// Address.
    #[serde(deserialize_with = "lenient::text")]
    address: String,
    /// Mask.
    #[serde(deserialize_with = "lenient::text")]
    mask: String,
}

/// A configured keepalive.
#[derive(Deserialize)]
struct Keepalive {
    /// Seconds.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    interval: Option<String>,
}

/// The WireGuard status of every entry of the `show interface` answer `answer` that has
/// one, by key.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] when an entry's `wireguard` member
/// does not decode.
pub(super) fn shown(router: &str, answer: &Value) -> Result<BTreeMap<String, ShownTunnel>> {
    let entries: BTreeMap<String, Shown> = decode::value(router, "show interface", answer)?;
    Ok(entries
        .into_iter()
        .filter_map(|(name, entry)| Some((name, entry.wireguard?)))
        .collect())
}

/// The WireGuard settings of every entry of the `interface` configuration node `node`
/// that has them, by key.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] when an entry's `wireguard` member
/// does not decode.
pub(super) fn configured(router: &str, node: &Value) -> Result<BTreeMap<String, ConfiguredTunnel>> {
    let entries: BTreeMap<String, Configured> = decode::value(router, "show rc interface", node)?;
    Ok(entries
        .into_iter()
        .filter_map(|(name, entry)| Some((name, entry.wireguard?)))
        .collect())
}

/// One connection's status and settings as one record; a peer in either answer is listed,
/// in the order of its public key.
///
/// A router that reports its public key holds the private key it derives from, so the
/// private key counts as present then.
pub(super) fn status(shown: ShownTunnel, configured: Option<ConfiguredTunnel>) -> WireGuardStatus {
    let mut peers = BTreeMap::new();
    let mut private = shown.private_key.is_some() || shown.public_key.is_some();
    if let Some(settings) = configured {
        private |= settings.private_key.is_some();
        for peer in settings.peer {
            drop(peers.insert(peer.key.clone(), setting_row(peer)));
        }
    }
    for peer in shown.peer {
        let row = peers.entry(peer.public_key.clone()).or_default();
        status_row(row, peer);
    }
    WireGuardStatus {
        public_key: shown.public_key.map(PublicKey::new),
        listen_port: shown.listen_port,
        private_key_present: Some(SecretPresence { present: private }),
        peers: peers.into_values().collect(),
        status: shown.status,
    }
}

/// A peer's settings as its status record.
fn setting_row(peer: ConfiguredPeer) -> WireGuardPeerStatus {
    let allowed: Vec<String> = peer
        .allow_ips
        .into_iter()
        .flat_map(|range| [range.address, range.mask])
        .collect();
    WireGuardPeerStatus {
        public_key: Some(PublicKey::new(peer.key)),
        comment: peer.comment,
        endpoint: peer
            .endpoint
            .and_then(|endpoint| endpoint.address)
            .map(|address| vec![address]),
        allowed_ips: (!allowed.is_empty()).then_some(allowed),
        keepalive_interval: peer
            .keepalive
            .and_then(|keepalive| keepalive.interval)
            .map(|seconds| vec![seconds]),
        preshared_key_present: Some(SecretPresence {
            present: peer.preshared_key.is_some(),
        }),
        ..WireGuardPeerStatus::default()
    }
}

/// Adds a peer's status to its record.
fn status_row(row: &mut WireGuardPeerStatus, peer: ShownPeer) {
    row.public_key = Some(PublicKey::new(peer.public_key));
    row.description = peer.description;
    row.enabled = peer.enabled;
    row.online = peer.online;
    row.last_handshake = peer.last_handshake;
    row.rxbytes = peer.rxbytes;
    row.txbytes = peer.txbytes;
    row.remote_address = peer.remote_address;
    row.remote_port = peer.remote_port;
    row.local_address = peer.local_address;
    row.local_port = peer.local_port;
    row.via = peer.via;
    row.fwmark = peer.fwmark;
}
