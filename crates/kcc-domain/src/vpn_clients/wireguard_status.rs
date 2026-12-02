//! Secret-free WireGuard connection and peer status, as `show interface` and the
//! `interface` configuration node report them.
//!
//! A public key is not shown, returned or logged by kcc: [`PublicKey`] serializes and
//! prints as its fingerprint, and a peer is identified by it everywhere. The full key
//! stays in memory for the code that must address the peer on the router.

use alloc::collections::BTreeMap;
use core::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::SecretPresence;

/// Characters of a public key its fingerprint keeps; the label of the peer's telemetry
/// series is the same prefix.
pub const FINGERPRINT_CHARS: usize = 8;

/// A WireGuard public key as the router reports it.
///
/// It serializes and debug-prints as its [fingerprint](Self::fingerprint), the first 8
/// characters, so no result, document or log line made from a status holds the key. Only
/// [`expose`](Self::expose) gives the whole key, to address the peer on the router.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub struct PublicKey(String);

impl PublicKey {
    /// The key `key`.
    #[inline]
    #[must_use]
    pub const fn new(key: String) -> Self {
        Self(key)
    }

    /// The first 8 characters of the key.
    #[inline]
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        let end = self
            .0
            .char_indices()
            .nth(FINGERPRINT_CHARS)
            .map_or(self.0.len(), |(index, _)| index);
        self.0.get(..end).unwrap_or_default()
    }

    /// The whole key: for the command that addresses the peer on the router, never for
    /// output.
    #[inline]
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for PublicKey {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicKey")
            .field(&self.fingerprint())
            .finish()
    }
}

impl Serialize for PublicKey {
    #[inline]
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.fingerprint())
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    #[inline]
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self)
    }
}

/// Secret-free WireGuard peer status.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct WireGuardPeerStatus {
    /// Peer public key; serialized as its `fingerprint`.
    #[serde(rename(serialize = "fingerprint", deserialize = "public-key"))]
    pub public_key: Option<PublicKey>,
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
    /// Router-derived public key; serialized as its `fingerprint`.
    #[serde(rename(serialize = "fingerprint", deserialize = "public-key"))]
    pub public_key: Option<PublicKey>,
    /// UDP listen port.
    #[serde(rename = "listen-port")]
    pub listen_port: Option<String>,
    /// Whether a private key exists, never its value.
    #[serde(rename = "private-key")]
    pub private_key_present: Option<SecretPresence>,
    /// Peers in the order of their public keys.
    #[serde(deserialize_with = "keyed_peers")]
    pub peers: Vec<WireGuardPeerStatus>,
    /// The connection's status word.
    pub status: Option<String>,
}

/// The peers of a router that reports them as an object keyed by public key, as a list in
/// key order; a peer that does not name its key gets the key it is listed under.
///
/// # Errors
///
/// Returns the deserializer's error when the peers are not an object of peer objects.
fn keyed_peers<'de, D>(deserializer: D) -> Result<Vec<WireGuardPeerStatus>, D::Error>
where
    D: Deserializer<'de>,
{
    let keyed = BTreeMap::<String, WireGuardPeerStatus>::deserialize(deserializer)?;
    Ok(keyed
        .into_iter()
        .map(|(key, mut peer)| {
            if peer.public_key.is_none() {
                peer.public_key = Some(PublicKey::new(key));
            }
            peer
        })
        .collect())
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use serde_json::json;

    use super::{PublicKey, WireGuardStatus};

    /// Todo 32: a key serializes and prints as its fingerprint, never whole.
    #[test]
    fn a_public_key_serializes_and_prints_as_its_fingerprint() {
        let key = PublicKey::new("abcdefghijklmnop".to_owned());
        assert_eq!(key.fingerprint(), "abcdefgh");
        assert_eq!(key.expose(), "abcdefghijklmnop");
        assert_eq!(
            serde_json::to_string(&key).unwrap_or_default(),
            "\"abcdefgh\""
        );
        assert!(!format!("{key:?}").contains("ijklmnop"));
        assert_eq!(PublicKey::new("abc".to_owned()).fingerprint(), "abc");
        let wide = "\u{e9}".repeat(9);
        assert_eq!(
            PublicKey::new(wide).fingerprint(),
            "\u{e9}".repeat(8),
            "characters, not bytes"
        );
    }

    /// Todo 32: the flat shape's peers, an object keyed by public key, read as a list in the
    /// order of the keys; a peer that does not name its key gets the one it is listed under.
    #[test]
    fn peers_keyed_by_their_key_read_as_a_list_in_key_order() {
        let status: WireGuardStatus = serde_json::from_value(json!({
            "peers": {
                "zz-key-2": {"public-key": "zz-key-2", "comment": "last"},
                "aa-key-1": {"comment": "first"}
            }
        }))
        .unwrap_or_default();
        let listed: Vec<_> = status
            .peers
            .iter()
            .map(|peer| {
                (
                    peer.public_key.as_ref().map(PublicKey::expose),
                    peer.comment.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                (Some("aa-key-1"), Some("first")),
                (Some("zz-key-2"), Some("last"))
            ]
        );
    }
}
