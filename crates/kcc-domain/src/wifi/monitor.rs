//! The Wi-Fi monitor reads of a radio. Nothing here changes the router.
//!
//! They are its channels, the utilisation of its channel and the spectrum of a channel over
//! time (`show interface <radio> channels`, `channel-utilization rrd` and `spectrum rrd`).
//!
//! Evidence: the capture of a KN-1811 on 5.1.10 holds none of the three (the router refused
//! them without a radio), and the catalog marks both `rrd` reads absent on that model; the
//! shapes are assumed (see [`crate::series`]) and a model without a read refuses it before a
//! request is sent ([`DomainError::Validation`]). The radio must be one the router lists, in
//! its exact spelling, before any read.

use alloc::collections::BTreeMap;

use kcc_rci::ObjectName;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::radios;
use crate::{
    DomainError, Result, RouterCtx, decode, lenient,
    series::{Series, Window},
    show_args,
};

/// The most channels of a radio kept.
pub const MAX_CHANNELS: usize = 200;

/// One channel a radio can use.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Channel {
    /// The channel number.
    #[serde(
        alias = "channel",
        alias = "id",
        deserialize_with = "lenient::opt_number"
    )]
    pub number: Option<u64>,
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// The channels of a radio.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Channels {
    /// The first [`MAX_CHANNELS`] channels at most.
    pub rows: Vec<Channel>,
    /// How many channels the router listed.
    pub total: usize,
}

/// The radio `radio` as the router's own object name, listed in its exact spelling.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no radio of that name.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, one read request; cancellation changes nothing on the router.
async fn listed(router: &RouterCtx, radio: &str) -> Result<ObjectName> {
    let name: ObjectName = radio.parse().map_err(|_error| DomainError::ItemAbsent)?;
    radios::require(router, &name).await?;
    Ok(name)
}

/// Reads the channels of the radio `radio`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] for a radio the router does not list,
/// [`DomainError::Validation`] when the router's model lacks the read, and the read's errors
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests only; cancellation changes nothing on the
// router.
#[inline]
pub async fn read_channels(router: &RouterCtx, radio: &str) -> Result<Channels> {
    let name = listed(router, radio).await?;
    let answer = show_args::read(router, "show interface channels", json!({"name": name})).await?;
    let listed_rows = match &answer {
        Value::Object(members) => members.values().find(|member| member.is_array()),
        Value::Array(_) => Some(&answer),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            return Err(DomainError::InvalidResponse);
        }
    };
    let mut rows: Vec<Channel> = listed_rows.map_or_else(
        || Ok(Vec::new()),
        |list| decode::value(router.client.log_id(), "show interface channels", list),
    )?;
    let total = rows.len();
    rows.truncate(MAX_CHANNELS);
    Ok(Channels { rows, total })
}

/// Reads the utilisation of the channel of `radio` over time (`load` or `valid`).
///
/// # Errors
///
/// As [`read_channels`], and [`DomainError::Validation`] for an attribute or detail the
/// catalog does not know.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests only; cancellation changes nothing on the
// router.
#[inline]
pub async fn read_utilization(
    router: &RouterCtx,
    radio: &str,
    window: Window<'_>,
) -> Result<Series> {
    let name = listed(router, radio).await?;
    let mut arguments = window.arguments();
    drop(arguments.insert("name".to_owned(), json!(name)));
    let answer = show_args::read(
        router,
        "show interface channel-utilization rrd",
        Value::Object(arguments),
    )
    .await?;
    Series::decode(&answer)
}

/// Reads the spectrum of `channel` of `radio` over time (`active`, `dfs`, `load`, `radar` or
/// `valid`).
///
/// # Errors
///
/// As [`read_utilization`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests only; cancellation changes nothing on the
// router.
#[inline]
pub async fn read_spectrum(
    router: &RouterCtx,
    (radio, channel): (&str, u32),
    window: Window<'_>,
) -> Result<Series> {
    let name = listed(router, radio).await?;
    let mut arguments = window.arguments();
    drop(arguments.insert("name".to_owned(), json!(name)));
    drop(arguments.insert("channel".to_owned(), json!(channel)));
    let answer = show_args::read(
        router,
        "show interface spectrum rrd",
        Value::Object(arguments),
    )
    .await?;
    Series::decode(&answer)
}
