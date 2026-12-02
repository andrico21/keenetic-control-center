//! Tolerant interface response models.

use alloc::collections::BTreeMap;
use core::mem;

use kcc_config::mask::is_secret_name;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::vpn_clients::wireguard_status::PublicKey;

/// Interface summary returned by `show interface`.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Interface {
    /// Stable interface identifier.
    pub id: Option<String>,
    /// Operator-visible description.
    pub description: Option<String>,
    /// Router interface type.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// Physical or logical link state.
    pub link: Option<String>,
    /// Administrative state.
    pub state: Option<String>,
    /// Primary address, when present.
    pub address: Option<String>,
    /// Whether this interface participates in global routing.
    pub global: Option<bool>,
    /// Whether this interface supplies the default gateway.
    pub defaultgw: Option<bool>,
    /// Global-routing priority, when reported.
    pub priority: Option<u32>,
    /// Interface security zone.
    #[serde(rename = "security-level")]
    pub security_level: Option<String>,
    /// Unmodelled router fields, without the credentials and keys `show interface` carries:
    /// `authentication` keeps only which credentials are stored (each `true`), `ns3`
    /// members are dropped, every `public-key` (the router's own WireGuard key and each
    /// peer's, whatever the depth) reads as its 8-character fingerprint, a peer listed by
    /// its public key is listed by the fingerprint, and a member whose name is a secret
    /// (`kcc_config::mask::is_secret_name`) reads `<redacted>`.
    #[serde(flatten, deserialize_with = "without_credentials")]
    pub extra: BTreeMap<String, Value>,
}

/// What a secret-named member of `show interface` reads at the read boundary.
const MASKED: &str = "<redacted>";

/// The member that holds a WireGuard public key, which is shown as its fingerprint.
const PUBLIC_KEY: &str = "public-key";

/// The member that lists the peers of a WireGuard connection by their public keys, in the
/// shape of firmware that reports the connection flat.
const PEERS: &str = "peers";

/// Unmodelled interface fields at the read boundary, without their credentials and keys.
///
/// `authentication` is reduced to the names of the stored credentials, every `ns3` member is
/// removed, every WireGuard public key is shown as its fingerprint and every other
/// secret-named member is masked.
///
/// # Errors
///
/// Returns the deserializer's error when the unmodelled interface fields are not a map of JSON
/// values.
fn without_credentials<'de, D>(deserializer: D) -> Result<BTreeMap<String, Value>, D::Error>
where
    D: Deserializer<'de>,
{
    let mut extra = BTreeMap::<String, Value>::deserialize(deserializer)?;
    drop(extra.remove("ns3"));
    extra.values_mut().for_each(drop_ns3);
    let credentials = extra.remove("authentication");
    for (name, member) in &mut extra {
        shield(name, member);
    }
    if let Some(Value::Object(stored)) = credentials {
        let presence = stored
            .into_iter()
            .map(|(name, _secret)| (name, Value::Bool(true)));
        drop(extra.insert(
            "authentication".to_owned(),
            Value::Object(presence.collect()),
        ));
    }
    Ok(extra)
}

/// Removes every `ns3` member below `value`.
fn drop_ns3(value: &mut Value) {
    match value {
        Value::Object(object) => {
            drop(object.remove("ns3"));
            object.values_mut().for_each(drop_ns3);
        }
        Value::Array(items) => items.iter_mut().for_each(drop_ns3),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// Makes the member `name` of an interface answer safe to show: a public key becomes its
/// fingerprint, a secret-named member the marker, and any other member is searched below.
fn shield(name: &str, member: &mut Value) {
    if name == PUBLIC_KEY {
        *member = match member {
            Value::String(key) => Value::String(fingerprint(key)),
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::Array(_)
            | Value::Object(_) => Value::String(MASKED.to_owned()),
        };
    } else if is_secret_name(name) {
        *member = Value::String(MASKED.to_owned());
    } else {
        if name == PEERS {
            by_fingerprint(member);
        }
        shield_below(member);
    }
}

/// Shields every member below `value`.
fn shield_below(value: &mut Value) {
    match value {
        Value::Object(object) => {
            for (name, member) in object.iter_mut() {
                shield(name, member);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(shield_below),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

/// The fingerprint of the public key `key`, the form the VPN reads show it in.
fn fingerprint(key: &str) -> String {
    PublicKey::new(key.to_owned()).fingerprint().to_owned()
}

/// Lists the peers of `peers`, when it is an object keyed by their public keys, by the
/// fingerprint of each key; a fingerprint two peers share gets a number after it.
fn by_fingerprint(peers: &mut Value) {
    let Value::Object(keyed) = peers else {
        return;
    };
    let mut listed = serde_json::Map::new();
    for (key, peer) in mem::take(keyed) {
        let shown = fingerprint(&key);
        let mut name = shown.clone();
        let mut number = 1_usize;
        while listed.contains_key(&name) {
            number = number.saturating_add(1);
            name = format!("{shown}-{number}");
        }
        drop(listed.insert(name, peer));
    }
    *keyed = listed;
}

/// Interface counter set.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct InterfaceStatistics {
    /// Stable interface identifier.
    pub id: Option<String>,
    /// Received bytes.
    pub rxbytes: Option<u64>,
    /// Transmitted bytes.
    pub txbytes: Option<u64>,
    /// Received packets.
    pub rxpackets: Option<u64>,
    /// Transmitted packets.
    pub txpackets: Option<u64>,
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Traffic-history response.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct TrafficHistory {
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
