//! The traffic charts of the clients. Reads only.
//!
//! They are who moved the most traffic (`show ip hotspot summary` and `chart`) and one client's
//! traffic over time (`show ip hotspot <mac> rrd`).
//!
//! Evidence: the capture of a KN-1811 on 5.1.10 holds no answer of these reads (the router
//! refused them without arguments; `chart` answered with an accounting error); the shapes are
//! assumed (see [`crate::series`]). A client's MAC address, name and address are private
//! rows: this module logs nothing, and a client the router does not list is refused before a
//! series is read.

use serde_json::{Value, json};

use super::read_client;
use crate::{
    DomainError, Result, RouterCtx,
    series::{Ranking, Series, Window},
    show_args,
};

/// The most clients a ranking asks the router for when the caller names no count.
pub const DEFAULT_COUNT: u32 = 10;

/// Reads the clients that moved the most traffic: `window.attribute` is `rxbytes`, `rxspeed`,
/// `txbytes` or `txspeed`, and `count` (at most [`crate::series::MAX_ROWS`] rows are kept) how
/// many rows to ask for.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for an attribute, detail or count the catalog does not
/// know, and the read's errors ([`DomainError::Rci`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, one read request; cancellation changes nothing on the
// router.
#[inline]
pub async fn read_summary(
    router: &RouterCtx,
    window: Window<'_>,
    count: Option<u32>,
) -> Result<Ranking> {
    let mut arguments = window.arguments();
    drop(arguments.insert("count".to_owned(), json!(count.unwrap_or(DEFAULT_COUNT))));
    let answer =
        show_args::read(router, "show ip hotspot summary", Value::Object(arguments)).await?;
    Ranking::decode(&answer)
}

/// Reads the router's traffic chart of the clients.
///
/// # Errors
///
/// As [`read_summary`], and [`DomainError::Rci`] when the router keeps no accounting.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, one read request; cancellation changes nothing on the
// router.
#[inline]
pub async fn read_chart(router: &RouterCtx) -> Result<Ranking> {
    let answer = show_args::read(router, "show ip hotspot chart", json!({})).await?;
    Ranking::decode(&answer)
}

/// Reads one client's traffic over time: `window.attribute` is `rxbytes`, `rxspeed`,
/// `txbytes` or `txspeed`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] for a MAC address the router does not list as a
/// client, and otherwise the errors of [`read_summary`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, read requests only; cancellation changes nothing on the
// router.
#[inline]
pub async fn read_series(router: &RouterCtx, mac: &str, window: Window<'_>) -> Result<Series> {
    let listed = read_client(router, mac)
        .await?
        .and_then(|client| client.mac)
        .ok_or(DomainError::ItemAbsent)?;
    let mut arguments = window.arguments();
    drop(arguments.insert("mac".to_owned(), json!(listed)));
    let answer = show_args::read(router, "show ip hotspot rrd", Value::Object(arguments)).await?;
    Series::decode(&answer)
}
