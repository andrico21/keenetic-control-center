//! The raw members of `show rc mws` the settings read decodes.

use serde::Deserialize;
use serde_json::Value;

use crate::lenient;

/// The `backhaul` node of `show rc mws`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Backhaul {
    /// `mws backhaul shutdown`.
    #[serde(deserialize_with = "lenient::boolean")]
    pub shutdown: bool,
}

/// A flag node of `show rc mws`, wrapped to be read as a member.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Flag {
    /// The flag.
    #[serde(deserialize_with = "lenient::boolean")]
    pub on: bool,
}

/// One `member[]` row of `show rc mws`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct MemberRow {
    /// The member id.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub member: Option<String>,
    /// The member's update settings.
    pub update: Update,
}

/// The `update` node of a member row.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct Update {
    /// `mws member <id> update channel`.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub channel: Option<String>,
}

/// The member `name` of the `mws` node an answer holds, or `default` for a node the router
/// lacks.
pub(super) fn node(mws: Option<&Value>, name: &str, default: Value) -> Value {
    mws.and_then(|found| found.get(name))
        .cloned()
        .unwrap_or(default)
}
