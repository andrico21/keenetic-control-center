//! Reading the tunnel connections: `show interface` for the state, `show rc interface` for
//! the configuration.
//!
//! A server or far end and a password are only counted: their text is never decoded into the
//! read model.

use alloc::collections::{BTreeMap, BTreeSet};
use core::{
    hash::{Hash as _, Hasher as _},
    str::from_utf8,
};
use std::hash::DefaultHasher;

use kcc_rci::ConfigKind;
use secrecy::ExposeSecret as _;
use serde::{Deserialize, de::IgnoredAny};
use serde_json::{Value, json};

use super::{Tunnel, TunnelKind};
use crate::{DomainError, Result, RouterCtx, decode, lenient, rc_nodes, read_show};

/// The credentials of an interface: the login is shown, the password only counted.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Credentials {
    /// The login.
    #[serde(deserialize_with = "lenient::opt_text")]
    identity: Option<String>,
    /// The password.
    password: Option<IgnoredAny>,
}

/// The `EoIP` member of a tunnel.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Eoip {
    /// The tunnel number.
    #[serde(deserialize_with = "lenient::opt_number")]
    id: Option<u64>,
}

/// The `tunnel` member of an interface: its ends and its `EoIP` number.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Ends {
    /// The near end.
    source: Option<Value>,
    /// The far end, only counted.
    destination: Option<IgnoredAny>,
    /// The `EoIP` number.
    eoip: Eoip,
}

/// One interface of the `interface` node, as far as a tunnel connection is read from it.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Configured {
    /// Whether the configuration brings the interface up.
    #[serde(deserialize_with = "lenient::opt_boolean")]
    up: Option<bool>,
    /// The description.
    #[serde(deserialize_with = "lenient::opt_text")]
    description: Option<String>,
    /// The server, only counted.
    peer: Option<IgnoredAny>,
    /// The login and password.
    authentication: Credentials,
    /// The ends.
    tunnel: Ends,
}

/// The type and state `show interface` reports of an interface.
#[derive(Default)]
struct Shown {
    /// The type, as the router spells it.
    kind: Option<String>,
    /// The state.
    state: Option<String>,
}

/// Reads the tunnel connections: every interface that `show interface` or the configuration
/// lists and whose type or name is a tunnel kind's, in name order.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests; cancellation changes nothing on the router.
pub(super) async fn tunnels(router: &RouterCtx) -> Result<Vec<Tunnel>> {
    let value: Value = read_show(&router.client, &["show", "interface"]).await?;
    let root = value.pointer("/show/interface").unwrap_or(&value);
    let mut shown = BTreeMap::new();
    for (name, item) in root.as_object().into_iter().flatten() {
        let text = |key: &str| item.get(key).and_then(Value::as_str).map(str::to_owned);
        let row = Shown {
            kind: text("type"),
            state: text("state"),
        };
        drop(shown.insert(name.clone(), row));
    }
    let node = rc_nodes::read(router, &[("interface", json!({}))])
        .await?
        .pop()
        .flatten();
    let mut configured: BTreeMap<String, Configured> = match &node {
        Some(tree) => decode::value(router.client.log_id(), "show rc interface", tree)?,
        None => BTreeMap::new(),
    };
    let names = shown
        .keys()
        .chain(configured.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut rows = Vec::new();
    for name in names {
        let reported = shown.get(&name);
        let Some(kind) =
            TunnelKind::of_interface(reported.and_then(|row| row.kind.as_deref()), &name)
        else {
            continue;
        };
        let config = configured.remove(&name).unwrap_or_default();
        rows.push(Tunnel {
            id: name,
            kind,
            up: config.up.unwrap_or(false),
            state: reported.and_then(|row| row.state.clone()),
            description: config.description,
            login: config.authentication.identity,
            source: config.tunnel.source.and_then(|source| match source {
                Value::String(text) => Some(text),
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::Array(_)
                | Value::Object(_) => None,
            }),
            eoip_id: config
                .tunnel
                .eoip
                .id
                .and_then(|number| u32::try_from(number).ok()),
            peer_set: config.peer.is_some() || config.tunnel.destination.is_some(),
            password_set: config.authentication.password.is_some(),
        });
    }
    Ok(rows)
}

/// What the running configuration holds of one connection, apart from whether it is up: the
/// server or far end, the login, the password as stored, the addresses and every other setting.
///
/// Two stamps of the same connection are equal when nobody changed any of it between them. A
/// stamp is a digest of the connection's lines: no value is kept, and the text is hashed in
/// place, in the wiped buffer the router's answer arrived in.
#[derive(Eq, PartialEq)]
pub(super) struct Stamp(Option<u64>);

/// Takes the stamp of the connection `id`: none when the configuration has no such interface.
///
/// # Errors
///
/// Returns an error when the router request fails or the configuration is not text
/// ([`crate::DomainError::Rci`], [`crate::DomainError::InvalidResponse`]).
// NOT cancel-safe: see [`tunnels`].
pub(super) async fn stamp(router: &RouterCtx, id: &str) -> Result<Stamp> {
    let bytes = router.client.download_config(ConfigKind::Running).await?;
    let text = from_utf8(bytes.expose_secret()).map_err(|_error| DomainError::InvalidResponse)?;
    let header = format!("interface {id}");
    let mut lines = text.lines().skip_while(|line| line.trim_end() != header);
    if lines.next().is_none() {
        return Ok(Stamp(None));
    }
    let mut digest = DefaultHasher::new();
    for line in lines.take_while(|line| line.starts_with(' ')) {
        let setting = line.trim();
        if setting != "up" {
            setting.hash(&mut digest);
        }
    }
    Ok(Stamp(Some(digest.finish())))
}
