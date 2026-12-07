//! The three reads of the dynamic DNS: its profiles, their update state and the services.

use serde_json::{Value, json};

use super::models::{Profile, Row, State, Updater};
use crate::{Result, RouterCtx, decode, lenient, rc_nodes, read_show};

/// Reads the dynamic DNS profiles from `show rc dyndns`, in the router's key order; none when
/// the router keeps no such node.
///
/// # Errors
///
/// Returns an error when the router request fails or the profiles do not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
#[inline]
pub async fn profiles(router: &RouterCtx) -> Result<Vec<Profile>> {
    let mut nodes = rc_nodes::read(router, &[("dyndns", json!({}))]).await?;
    let node = nodes.pop().flatten();
    let Some(found) = node.as_ref().and_then(|dyndns| dyndns.get("profile")) else {
        return Ok(Vec::new());
    };
    let rows: Vec<Row> = decode::value(
        router.client.log_id(),
        "show rc dyndns",
        &lenient::keyed_rows(found, "name"),
    )?;
    Ok(rows.into_iter().map(Profile::from).collect())
}

/// Reads how the router's updates went, one row per profile, from `show dyndns`.
///
/// # Errors
///
/// Returns an error when the router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn state(router: &RouterCtx) -> Result<Vec<State>> {
    let answer: Value = read_show(&router.client, &["show", "dyndns"]).await?;
    decode::value(
        router.client.log_id(),
        "show dyndns",
        &lenient::listed(&answer),
    )
}

/// Reads the services the router can update, from `show dyndns updaters`.
///
/// # Errors
///
/// Returns an error when the router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn updaters(router: &RouterCtx) -> Result<Vec<Updater>> {
    let answer: Value = read_show(&router.client, &["show", "dyndns", "updaters"]).await?;
    decode::value(
        router.client.log_id(),
        "show dyndns updaters",
        &lenient::unwrap_envelope(&answer, "updater"),
    )
}
