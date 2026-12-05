//! WireGuard connection and peer status, as `show interface` and the `interface`
//! configuration node report them.
//!
//! A public key is not a secret and is read whole, the router's own and each peer's. A
//! private or preshared key is read as present or absent; its value is kept only by the read
//! that asked for key values, as a [`KeyState`].

use alloc::collections::BTreeMap;
use core::fmt;

use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::SecretPresence;

/// What a read reports of a WireGuard private or preshared key: whether the router has one
/// and, only for a read that asked for key values, the key itself.
///
/// The value is a secret: `Debug` shows only whether one is held, and serializing writes it
/// as the key's own string. Without a value it serializes as `{"present": ..}`, exactly as
/// [`SecretPresence`] does.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct KeyState {
    /// Whether the router reports a key.
    present: bool,
    /// The key, held only by a read that asked for key values and only when the router
    /// reported it once and as text.
    value: Option<SecretString>,
}

impl KeyState {
    /// A key the router has (`present`) or lacks, with no value.
    #[inline]
    #[must_use]
    pub const fn new(present: bool) -> Self {
        Self {
            present,
            value: None,
        }
    }

    /// A key the router reported as `value`.
    pub(super) const fn revealed(value: SecretString) -> Self {
        Self {
            present: true,
            value: Some(value),
        }
    }

    /// The same key without its value.
    pub(super) fn concealed(self) -> Self {
        Self::new(self.present)
    }

    /// Whether the router reports a key, whether or not this state holds its value.
    #[inline]
    #[must_use]
    pub const fn present(&self) -> bool {
        self.present
    }

    /// The key itself, when the read that made this state asked for key values and the router
    /// reported it.
    #[inline]
    #[must_use]
    pub const fn value(&self) -> Option<&SecretString> {
        self.value.as_ref()
    }
}

impl fmt::Debug for KeyState {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { present, value } = self;
        f.debug_struct("KeyState")
            .field("present", present)
            .field("revealed", &value.is_some())
            .finish()
    }
}

/// Compares the key texts too: for model equality in tests, never to authenticate anything.
impl PartialEq for KeyState {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        let Self { present, value } = self;
        let Self {
            present: other_present,
            value: other_value,
        } = other;
        present == other_present
            && value.as_ref().map(SecretString::expose_secret)
                == other_value.as_ref().map(SecretString::expose_secret)
    }
}

impl Serialize for KeyState {
    #[inline]
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match &self.value {
            Some(key) => serializer.serialize_str(key.expose_secret()),
            None => SecretPresence {
                present: self.present,
            }
            .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for KeyState {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        SecretPresence::deserialize(deserializer).map(|marker| Self::new(marker.present))
    }
}

/// WireGuard peer status.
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
    /// The peer's preshared key: whether one exists, and its value only for a read that asked
    /// for key values.
    #[serde(rename = "preshared-key")]
    pub preshared_key: Option<KeyState>,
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

/// WireGuard client details.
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
    /// The connection's private key: whether one exists, and its value only for a read that
    /// asked for key values.
    #[serde(rename = "private-key")]
    pub private_key: Option<KeyState>,
    /// Peers keyed by their whole public keys.
    pub peers: BTreeMap<String, WireGuardPeerStatus>,
    /// The connection's status word.
    pub status: Option<String>,
}
