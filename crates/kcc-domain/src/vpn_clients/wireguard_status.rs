//! Secret-free WireGuard connection and peer status, as `show interface` and the
//! `interface` configuration node report them.
//!
//! A public key is not a secret and is read whole, the router's own and each peer's. A
//! private or preshared key is read as present or absent and its value is dropped.

use alloc::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::SecretPresence;

/// Secret-free WireGuard peer status.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct WireGuardPeerStatus {
    /// Peer public key.
    #[serde(rename = "public-key")]
    pub public_key: Option<String>,
    /// Endpoint arguments: the address and the port, or the configured `address:port` as
    /// one argument.
    pub endpoint: Option<Vec<String>>,
    /// Allowed-address arguments: each address followed by its mask.
    #[serde(rename = "allow-ips")]
    pub allowed_ips: Option<Vec<String>>,
    /// Keepalive arguments.
    #[serde(rename = "keepalive-interval")]
    pub keepalive_interval: Option<Vec<String>>,
    /// Whether a preshared key exists, never its value.
    #[serde(rename = "preshared-key")]
    pub preshared_key_present: Option<SecretPresence>,
    /// The configuration's comment.
    pub comment: Option<String>,
    /// The status's description.
    pub description: Option<String>,
    /// Whether the peer is enabled.
    pub enabled: Option<bool>,
    /// Whether the peer is online.
    pub online: Option<bool>,
    /// Seconds since the last handshake, as the router counts them.
    #[serde(rename = "last-handshake")]
    pub last_handshake: Option<u64>,
    /// Bytes received from the peer.
    pub rxbytes: Option<u64>,
    /// Bytes sent to the peer.
    pub txbytes: Option<u64>,
    /// The address the peer was last seen at.
    #[serde(rename = "remote-endpoint-address")]
    pub remote_address: Option<String>,
    /// The port the peer was last seen at.
    #[serde(rename = "remote-port")]
    pub remote_port: Option<u64>,
    /// The router's address towards the peer.
    #[serde(rename = "local-endpoint-address")]
    pub local_address: Option<String>,
    /// The router's port towards the peer.
    #[serde(rename = "local-port")]
    pub local_port: Option<u64>,
    /// The interface the peer is reached through.
    pub via: Option<String>,
    /// The firewall mark of the peer's traffic.
    pub fwmark: Option<u64>,
}

/// Secret-free WireGuard client details.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct WireGuardStatus {
    /// Router-derived public key.
    #[serde(rename = "public-key")]
    pub public_key: Option<String>,
    /// UDP listen port.
    #[serde(rename = "listen-port")]
    pub listen_port: Option<String>,
    /// Whether a private key exists, never its value.
    #[serde(rename = "private-key")]
    pub private_key_present: Option<SecretPresence>,
    /// Peers keyed by their whole public keys.
    pub peers: BTreeMap<String, WireGuardPeerStatus>,
    /// The connection's status word.
    pub status: Option<String>,
}
