//! The schedules of the router's configuration (`show rc schedule`).
//!
//! An object keyed by schedule name whose entries hold the `description` and the `action`
//! rows. The schedule list takes each description from here, and the write read-backs
//! check the same node.

use alloc::collections::BTreeMap;

use serde::Deserialize;
use serde_json::json;

use crate::{Result, RouterCtx, decode, lenient, rc_nodes};

/// The configuration node of the schedules.
pub(super) const NODE: &str = "schedule";

/// One configured schedule, as far as the list needs it.
#[derive(Deserialize)]
struct Configured {
    /// Schedule name: the node's key.
    name: String,
    /// The configured description.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    description: Option<String>,
}

/// The configured description of each schedule; empty without a schedule node.
///
/// Decoded by row, so an error names `$[index]`, never a schedule or a value.
///
/// # Errors
///
/// Returns [`crate::DomainError::Rci`] when the router does not answer the node, and
/// [`crate::DomainError::UnreadableAnswer`] when it does not decode.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(super) async fn descriptions(router: &RouterCtx) -> Result<BTreeMap<String, String>> {
    let mut nodes = rc_nodes::read(router, &[(NODE, json!({}))]).await?;
    let Some(node) = nodes.pop().flatten() else {
        return Ok(BTreeMap::new());
    };
    let rows: Vec<Configured> = decode::value(
        router.client.log_id(),
        "show rc schedule",
        &lenient::keyed_rows(&node, "name"),
    )?;
    Ok(rows
        .into_iter()
        .filter_map(|row| Some((row.name, row.description?)))
        .collect())
}
