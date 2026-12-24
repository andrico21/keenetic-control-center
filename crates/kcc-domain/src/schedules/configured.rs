//! The schedules of the router's configuration (`show rc schedule`).
//!
//! An object keyed by schedule name whose entries hold the `description` and the `action`
//! rows. The schedule list takes each description from here, and the write read-backs
//! check the same node.

use alloc::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Result, RouterCtx, decode, lenient, rc_nodes};

/// The configuration node of the schedules.
pub(super) const NODE: &str = "schedule";

/// One configured action row of a schedule: its members as the router's text.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub(super) struct ConfiguredAction {
    /// `start` or `stop`.
    #[serde(deserialize_with = "lenient::text")]
    action: String,
    /// Minute.
    #[serde(deserialize_with = "lenient::text")]
    min: String,
    /// Hour.
    #[serde(deserialize_with = "lenient::text")]
    hour: String,
    /// Days of the week, as the router writes them.
    #[serde(deserialize_with = "lenient::text")]
    dow: String,
}

impl ConfiguredAction {
    /// Whether the row is the action `action` at `min`, `hour` and `dow`, as the router's text.
    pub(super) fn is(&self, (action, min, hour, dow): (&str, &str, &str, &str)) -> bool {
        (
            self.action.as_str(),
            self.min.as_str(),
            self.hour.as_str(),
            self.dow.as_str(),
        ) == (action, min, hour, dow)
    }

    /// The row's action, minute, hour and days.
    pub(super) fn words(self) -> (String, String, String, String) {
        (self.action, self.min, self.hour, self.dow)
    }
}

/// One configured schedule.
#[derive(Deserialize)]
pub(super) struct Configured {
    /// Schedule name: the node's key.
    name: String,
    /// The configured description.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    description: Option<String>,
    /// The configured action rows, decoded when a removal names one.
    #[serde(default)]
    action: Vec<Value>,
}

impl Configured {
    /// Whether the schedule is the one called `name`.
    pub(super) fn is_named(&self, name: &str) -> bool {
        self.name == name
    }

    /// The schedule's name.
    pub(super) fn name(&self) -> &str {
        &self.name
    }

    /// The action rows of the schedule, each decoded; a row that does not decode fails the
    /// read, so a removal never resolves against a row it cannot read.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DomainError::UnreadableAnswer`] naming the row, never a value.
    pub(super) fn actions(&self, router: &RouterCtx) -> Result<Vec<ConfiguredAction>> {
        decode::value(
            router.client.log_id(),
            "show rc schedule",
            &Value::Array(self.action.clone()),
        )
    }
}

/// The configured schedules; empty without a schedule node.
///
/// Decoded by row, so an error names `$[index]`, never a schedule or a value.
///
/// # Errors
///
/// Returns [`crate::DomainError::Rci`] when the router does not answer the node, and
/// [`crate::DomainError::UnreadableAnswer`] when it does not decode.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(super) async fn read(router: &RouterCtx) -> Result<Vec<Configured>> {
    let mut nodes = rc_nodes::read(router, &[(NODE, json!({}))]).await?;
    let Some(node) = nodes.pop().flatten() else {
        return Ok(Vec::new());
    };
    decode::value(
        router.client.log_id(),
        "show rc schedule",
        &lenient::keyed_rows(&node, "name"),
    )
}

/// The configured description of each schedule; empty without a schedule node.
///
/// # Errors
///
/// As [`read`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(super) async fn descriptions(router: &RouterCtx) -> Result<BTreeMap<String, String>> {
    Ok(read(router)
        .await?
        .into_iter()
        .filter_map(|row| Some((row.name, row.description?)))
        .collect())
}
