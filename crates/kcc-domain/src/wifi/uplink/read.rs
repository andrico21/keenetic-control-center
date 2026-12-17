//! Reading the stations: `show interface` for the state, `show rc interface` for the
//! configuration.
//!
//! A password is only counted: its text is never decoded into the read model.

use alloc::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, de::IgnoredAny};
use serde_json::{Value, json};

use super::{Uplink, WpsStatus};
use crate::{DomainError, Result, RouterCtx, decode, lenient, rc_nodes, read_show, show_args};

/// The type word `show interface` reports for a station.
const TYPE: &str = "WifiStation";

/// The credentials of a station: the password only counted.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Credentials {
    /// The password.
    #[serde(rename = "wpa-psk")]
    wpa_psk: Option<IgnoredAny>,
}

/// One interface of the `interface` node, as far as a station is read from it.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Configured {
    /// Whether the configuration brings the interface up.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    up: Option<bool>,
    /// The network name.
    #[serde(deserialize_with = "lenient::opt_text")]
    ssid: Option<String>,
    /// The description.
    #[serde(deserialize_with = "lenient::opt_text")]
    description: Option<String>,
    /// The password.
    authentication: Credentials,
    /// The security: a member per word.
    encryption: BTreeMap<String, Value>,
}

/// The state `show interface` reports of an interface.
#[derive(Default)]
struct Shown {
    /// The type, as the router spells it.
    kind: Option<String>,
    /// The state.
    state: Option<String>,
    /// The link.
    link: Option<String>,
    /// Whether the station is connected.
    connected: Option<bool>,
}

/// Whether `name` is the name of a station: its last path word starts with the type word.
fn named_as_station(name: &str) -> bool {
    name.rsplit('/')
        .next()
        .is_some_and(|word| word.starts_with(TYPE))
}

/// The security words of a station's `encryption` member that are switched on, bar the
/// generic `enable`.
fn security(members: &BTreeMap<String, Value>) -> Vec<String> {
    members
        .iter()
        .filter(|(word, on)| word.as_str() != "enable" && **on != Value::Bool(false))
        .map(|(word, _on)| word.clone())
        .collect()
}

/// Reads the stations: every interface that `show interface` or the configuration lists and
/// whose type or name is a station's, in name order.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) async fn uplinks(router: &RouterCtx) -> Result<Vec<Uplink>> {
    let configuration = rc_nodes::read(router, &[("interface", json!({}))])
        .await?
        .pop()
        .flatten();
    with(router, configuration.as_ref()).await
}

/// Reads the stations like [`uplinks`], with the `interface` node `configuration` of
/// `show rc` already read, so a page that reads it for something else reads it once.
///
/// # Errors
///
/// As [`uplinks`].
// NOT cancel-safe: see [`uplinks`].
pub(super) async fn with(router: &RouterCtx, configuration: Option<&Value>) -> Result<Vec<Uplink>> {
    let value: Value = read_show(&router.client, &["show", "interface"]).await?;
    let root = value.pointer("/show/interface").unwrap_or(&value);
    let mut shown = BTreeMap::new();
    for (name, item) in root.as_object().into_iter().flatten() {
        let text = |key: &str| item.get(key).and_then(Value::as_str).map(str::to_owned);
        let row = Shown {
            kind: text("type"),
            state: text("state"),
            link: text("link"),
            connected: text("connected").and_then(|word| {
                match word.to_ascii_lowercase().as_str() {
                    "yes" | "true" => Some(true),
                    "no" | "false" => Some(false),
                    _ => None,
                }
            }),
        };
        drop(shown.insert(name.clone(), row));
    }
    let mut configured: BTreeMap<String, Configured> = match configuration {
        Some(tree) => decode::value(router.client.log_id(), "show rc interface", tree)?,
        None => BTreeMap::new(),
    };
    let names = shown
        .iter()
        .filter(|(name, row)| {
            row.kind
                .as_deref()
                .is_some_and(|kind| kind.eq_ignore_ascii_case(TYPE))
                || (row.kind.is_none() && named_as_station(name))
        })
        .map(|(name, _row)| name.clone())
        .chain(
            configured
                .keys()
                .filter(|name| !shown.contains_key(*name) && named_as_station(name))
                .cloned(),
        )
        .collect::<BTreeSet<_>>();
    Ok(names
        .into_iter()
        .map(|name| {
            let reported = shown.get(&name);
            let config = configured.remove(&name).unwrap_or_default();
            Uplink {
                radio: name
                    .split_once('/')
                    .map(|(radio, _station)| radio.to_owned()),
                up: config.up.unwrap_or(false),
                state: reported.and_then(|row| row.state.clone()),
                link: reported.and_then(|row| row.link.clone()),
                connected: reported.and_then(|row| row.connected),
                ssid: config.ssid,
                security: security(&config.encryption),
                description: config.description,
                password_set: config.authentication.wpa_psk.is_some(),
                id: name,
            }
        })
        .collect())
}

/// Reads the WPS status of the station listed as `typed`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no station of that name, and the
/// errors of [`show_args::read`] and [`uplinks`].
// NOT cancel-safe: see [`uplinks`].
pub(super) async fn wps_status(router: &RouterCtx, typed: &str) -> Result<WpsStatus> {
    let rows = uplinks(router).await?;
    let row = rows
        .iter()
        .find(|row| row.id == typed)
        .ok_or(DomainError::ItemAbsent)?;
    let answer =
        show_args::read(router, "show interface wps status", json!({"name": row.id})).await?;
    let status = ["status", "state"]
        .into_iter()
        .find_map(|key| answer.get(key).and_then(Value::as_str).map(str::to_owned));
    Ok(WpsStatus {
        status: status.or_else(|| answer.as_str().map(str::to_owned)),
    })
}
