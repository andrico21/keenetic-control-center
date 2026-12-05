//! WireGuard connections as a 5.1.10 router reports them.
//!
//! The status is under `show interface <name>.wireguard` and the configuration under the
//! `interface` node's `<name>.wireguard`, each with its `peer` list; peers are joined by
//! their public key.
//!
//! Only the members kcc shows are read. A secret member (a private or preshared key) is read
//! as present or absent; its text is kept, as a secret, only when the read asks for key values
//! ([`Keys::Shown`]), and is dropped otherwise.

use alloc::collections::{BTreeMap, BTreeSet};
use core::result::Result as CoreResult;

use secrecy::SecretString;
use serde::{Deserialize, Deserializer};
use serde_json::Value;

use super::{KeyState, WireGuardPeerStatus, WireGuardStatus};
use crate::{Result, decode, lenient};

/// Whether a read keeps the WireGuard private and preshared key values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Keys {
    /// Only whether each key exists.
    Hidden,
    /// The text of each key the router reports.
    Shown,
}

/// A key member of an answer: its text, or a value of another kind or an empty text, which
/// shows that a key exists and has nothing to show.
enum KeyMember {
    /// The key.
    Text(SecretString),
    /// Anything else.
    Other,
}

impl<'de> Deserialize<'de> for KeyMember {
    fn deserialize<D>(deserializer: D) -> CoreResult<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(match Value::deserialize(deserializer)? {
            Value::String(text) if !text.is_empty() => Self::Text(SecretString::from(text)),
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_)
            | Value::Object(_) => Self::Other,
        })
    }
}

/// What a key member says of its key: whether it exists (`implied` when something else says
/// so) and, for a read that shows keys, its text.
fn key_state(member: Option<KeyMember>, implied: bool, keys: Keys) -> KeyState {
    match (keys, member) {
        (Keys::Shown, Some(KeyMember::Text(text))) => KeyState::revealed(text),
        (Keys::Hidden | Keys::Shown, other) => KeyState::new(implied || other.is_some()),
    }
}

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
    /// The private key.
    #[serde(default, rename = "private-key")]
    private_key: Option<KeyMember>,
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
    /// The private key.
    #[serde(default, rename = "private-key")]
    private_key: Option<KeyMember>,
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
    /// The preshared key.
    #[serde(default, rename = "preshared-key")]
    preshared_key: Option<KeyMember>,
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
/// private key counts as present then. With [`Keys::Shown`] a key's text is kept when the
/// router reported it as text; a peer the configuration lists twice keeps no preshared text.
pub(super) fn status(
    shown: ShownTunnel,
    configured: Option<ConfiguredTunnel>,
    keys: Keys,
) -> WireGuardStatus {
    let ShownTunnel {
        public_key,
        listen_port,
        status,
        private_key,
        peer: reported,
    } = shown;
    let mut private = private_key;
    let mut peers = BTreeMap::new();
    let mut twice = BTreeSet::new();
    if let Some(settings) = configured {
        private = settings.private_key.or(private);
        for peer in settings.peer {
            let key = peer.key.clone();
            if peers.insert(key.clone(), setting_row(peer, keys)).is_some() {
                let _new: bool = twice.insert(key);
            }
        }
    }
    for key in twice {
        if let Some(row) = peers.get_mut(&key) {
            row.preshared_key = row.preshared_key.take().map(KeyState::concealed);
        }
    }
    for peer in reported {
        let row = peers.entry(peer.public_key.clone()).or_default();
        status_row(row, peer);
    }
    WireGuardStatus {
        private_key: Some(key_state(private, public_key.is_some(), keys)),
        public_key,
        listen_port,
        peers,
        status,
    }
}

/// A peer's settings as its status record.
fn setting_row(peer: ConfiguredPeer, keys: Keys) -> WireGuardPeerStatus {
    let allowed: Vec<String> = peer
        .allow_ips
        .into_iter()
        .flat_map(|range| [range.address, range.mask])
        .collect();
    WireGuardPeerStatus {
        public_key: Some(peer.key),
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
        preshared_key: Some(key_state(peer.preshared_key, false, keys)),
        ..WireGuardPeerStatus::default()
    }
}

/// Adds a peer's status to its record.
fn status_row(row: &mut WireGuardPeerStatus, peer: ShownPeer) {
    row.public_key = Some(peer.public_key);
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
