//! Wi-Fi networks: the `mws wlan` groups of the router's configuration.
//!
//! A network is what the router's own page calls an access point: one name and password on
//! every band, bound to a segment, with the options of 802.11r, 802.11k, client isolation,
//! band steering, WPS and multi-link operation. A 5.1.10 router keeps the groups in
//! `show rc mws`, below `wlan`, and answers a password and an 802.11r key as the text it
//! stores: this read keeps only whether each is set, and decodes neither into anything.

use alloc::{collections::BTreeMap, string::ToString as _};

use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_json::{Value, json};

use super::NetworkSwitch;
use crate::{Result, RouterCtx, decode, lenient, rc_nodes};

/// A Wi-Fi network.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub struct Network {
    /// The group's id, the word after `mws wlan`.
    pub id: String,
    /// Whether the network is enabled, when the configuration says.
    pub enabled: Option<bool>,
    /// The network name.
    pub ssid: Option<String>,
    /// The security mode, as the router reports it.
    pub encryption: Option<String>,
    /// The segment the network is bound to.
    pub segment: Option<String>,
    /// The bands the network is on.
    pub bands: Vec<String>,
    /// Each switch the configuration names: `true` when it is on, `false` when a `no` line
    /// turned it off. A switch that is not listed is at the router's default.
    pub switches: BTreeMap<NetworkSwitch, bool>,
    /// The 802.11r mobility domain.
    pub mobility_domain: Option<String>,
    /// Whether an 802.11r key is set; the key itself is never read into this model.
    pub ft_key_set: bool,
    /// Whether a Wi-Fi password is set, by presence only; never serialized.
    #[serde(skip_serializing)]
    pub password_set: bool,
}

/// A member `{"enable": <flag>}`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Flag {
    /// The flag.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    enable: Option<bool>,
}

/// The `ssid` member.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Named {
    /// The network name.
    #[serde(deserialize_with = "lenient::opt_text")]
    name: Option<String>,
}

/// The `bind` member.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Bound {
    /// The segment.
    #[serde(deserialize_with = "lenient::opt_text")]
    interface: Option<String>,
}

/// The `ft` member: fast transition (802.11r).
#[derive(Default, Deserialize)]
#[serde(default)]
struct Transition {
    /// Whether it is on.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    enable: Option<bool>,
    /// The mobility domain.
    #[serde(deserialize_with = "lenient::opt_text")]
    mdid: Option<String>,
    /// The inter-AP key, ignored: only its presence is read.
    iapp: Keyed,
}

/// A member holding one credential that is never read, only counted.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Keyed {
    /// The credential.
    key: Option<IgnoredAny>,
    /// The password of the `wpa` member.
    psk: Option<IgnoredAny>,
}

/// One group of the `wlan` node.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Row {
    /// The group id: the node's key.
    id: String,
    /// Whether the network is enabled.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    enable: Option<bool>,
    /// The network name.
    ssid: Named,
    /// The security mode.
    #[serde(deserialize_with = "lenient::opt_text")]
    encryption: Option<String>,
    /// The segment.
    bind: Bound,
    /// The bands, one text each.
    band: Option<Value>,
    /// Band steering.
    #[serde(rename = "band-steering")]
    band_steering: Flag,
    /// Fast transition.
    ft: Transition,
    /// Multi-link operation.
    mlo: Flag,
    /// Client isolation.
    #[serde(rename = "peer-isolation", deserialize_with = "lenient::opt_boolean")]
    peer_isolation: Option<bool>,
    /// 802.11k.
    rrm: Flag,
    /// WPS.
    wps: Flag,
    /// The password member.
    wpa: Keyed,
}

impl From<Row> for Network {
    #[inline]
    fn from(row: Row) -> Self {
        let named = [
            (NetworkSwitch::BandSteering, row.band_steering.enable),
            (NetworkSwitch::FastTransition, row.ft.enable),
            (NetworkSwitch::MultiLink, row.mlo.enable),
            (NetworkSwitch::ClientIsolation, row.peer_isolation),
            (NetworkSwitch::RadioMeasurement, row.rrm.enable),
            (NetworkSwitch::ProtectedSetup, row.wps.enable),
        ];
        Self {
            id: row.id,
            enabled: row.enable,
            ssid: row.ssid.name,
            encryption: row.encryption,
            segment: row.bind.interface,
            bands: bands(row.band.as_ref()),
            switches: named
                .into_iter()
                .filter_map(|(switch, on)| Some((switch, on?)))
                .collect(),
            mobility_domain: row.ft.mdid.filter(|mdid| !mdid.is_empty()),
            ft_key_set: row.ft.iapp.key.is_some(),
            password_set: row.wpa.psk.is_some(),
        }
    }
}

/// The bands `band` names: the text of each scalar of a list, or of a lone scalar.
fn bands(band: Option<&Value>) -> Vec<String> {
    let scalar = |value: &Value| match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => None,
    };
    match band {
        Some(Value::Array(items)) => items.iter().filter_map(scalar).collect(),
        Some(value) => scalar(value).into_iter().collect(),
        None => Vec::new(),
    }
}

/// Reads the Wi-Fi networks of the router: the groups of `show rc mws` below `wlan`, in id
/// order; none when the router keeps no such node.
///
/// # Errors
///
/// Returns an error when the router request fails or the groups do not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Vec<Network>> {
    let mut nodes = rc_nodes::read(router, &[("mws", json!({}))]).await?;
    let node = nodes.pop().flatten();
    let Some(groups) = node.as_ref().and_then(|mws| mws.get("wlan")) else {
        return Ok(Vec::new());
    };
    let rows: Vec<Row> = decode::value(
        router.client.log_id(),
        "show rc mws",
        &lenient::keyed_rows(groups, "id"),
    )?;
    Ok(rows.into_iter().map(Network::from).collect())
}
