//! Tolerant interface response models.

use alloc::collections::BTreeMap;

use kcc_config::mask::{PUBLIC_KEY, is_secret_name};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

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
    /// Unmodelled router fields, without the credentials `show interface` carries:
    /// `authentication` keeps only which credentials are stored (each `true`), `ns3`
    /// members are dropped, and a member whose name is a secret
    /// (`kcc_config::mask::is_secret_name`) reads `<redacted>`, whatever the depth. A
    /// WireGuard `public-key`, the router's own and each peer's, is not a secret and reads
    /// whole when it is a string; a member of that name of any other kind reads `<redacted>`.
    #[serde(flatten, deserialize_with = "without_credentials")]
    pub extra: BTreeMap<String, Value>,
}

/// What a secret-named member of `show interface` reads at the read boundary.
const MASKED: &str = "<redacted>";

/// Unmodelled interface fields at the read boundary, without their credentials and keys.
///
/// `authentication` is reduced to the names of the stored credentials, every `ns3` member is
/// removed and every secret-named member is masked.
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
    shield_endpoints(&mut extra);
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

/// Masks the private endpoints of a tunnel connection: the server of a PPP connection (`peer`)
/// and the far end of an IP tunnel (`tunnel.destination`).
fn shield_endpoints(extra: &mut BTreeMap<String, Value>) {
    if let Some(peer) = extra.get_mut("peer") {
        *peer = Value::String(MASKED.to_owned());
    }
    if let Some(destination) = extra
        .get_mut("tunnel")
        .and_then(Value::as_object_mut)
        .and_then(|tunnel| tunnel.get_mut("destination"))
    {
        *destination = Value::String(MASKED.to_owned());
    }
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

/// Makes the member `name` of an interface answer safe to show: a secret-named member
/// becomes the marker, so does a `public-key` that is not a string, and any other member is
/// searched below.
fn shield(name: &str, member: &mut Value) {
    if is_secret_name(name) || (name == PUBLIC_KEY && !member.is_string()) {
        *member = Value::String(MASKED.to_owned());
    } else {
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
