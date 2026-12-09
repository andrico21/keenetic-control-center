//! What the router's `ntce` configuration holds: `IntelliQoS`, the analyser's switches, the
//! upstream rate limits and the application filter profiles with their assignments.
//!
//! Captured on KN-1811 5.1.10 (`show rc ntce`): `qos{enable, category[]{category, priority}}`,
//! `stats{disable}` and `memory-watcher`, every flag a boolean. Assumed, by the catalog's
//! argument names and the shape of the DNS content filter, because that router keeps no
//! profile, assignment or upstream limit: `filter.profile` as a map keyed by profile name (or
//! a list of rows) of `{type, description, schedule, enable, application[], group[]}`,
//! `filter.assign.host[]` rows `{host, profile}`, `filter.assign.interface[]` rows
//! `{interface, profile}` and `upstream.rate-limit` as a map keyed by interface (or a list
//! of rows) of `{input, output}`, each a number or `auto`.
//!
//! A text member also takes a number, a flag the text `true` or `false`, a list a single
//! entry and a map of entries a list of rows naming themselves; any other shape fails the
//! read with its path, never a value.

mod decode;

use serde::{Deserialize, Serialize};
use serde_json::json;

use super::upstream::{Rate, opt_rate};
use crate::{DomainError, Result, RouterCtx, lenient, rc_nodes};

/// One `IntelliQoS` category and its priority.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Category {
    /// The category's word.
    #[serde(deserialize_with = "lenient::text")]
    pub category: String,
    /// Its priority; a lower number is served first.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub priority: Option<u64>,
}

/// The `IntelliQoS` settings.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Qos {
    /// Whether application classification and prioritisation is on.
    #[serde(alias = "enable", deserialize_with = "lenient::boolean")]
    pub enabled: bool,
    /// The priority of each category the router lists.
    #[serde(alias = "category", deserialize_with = "lenient::lists::one_or_many")]
    pub categories: Vec<Category>,
}

/// One application filter profile.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Profile {
    /// The profile's name.
    #[serde(deserialize_with = "lenient::text")]
    pub name: String,
    /// `deny` (a blacklist) or `permit` (a whitelist).
    #[serde(alias = "type", deserialize_with = "lenient::opt_text")]
    pub kind: Option<String>,
    /// The profile's description.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub description: Option<String>,
    /// The schedule during which the profile applies.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub schedule: Option<String>,
    /// Whether the profile is enabled; the router before 5.1 has no such switch.
    #[serde(alias = "enable", deserialize_with = "lenient::opt_boolean")]
    pub enabled: Option<bool>,
    /// The applications it names.
    #[serde(alias = "application", deserialize_with = "decode::names")]
    pub applications: Vec<String>,
    /// The groups of applications it names.
    #[serde(alias = "group", deserialize_with = "decode::names")]
    pub groups: Vec<String>,
}

/// A profile assigned to a client.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct HostAssignment {
    /// The client's MAC address as the router lists it.
    #[serde(alias = "mac", deserialize_with = "lenient::text")]
    pub host: String,
    /// The profile.
    #[serde(deserialize_with = "lenient::text")]
    pub profile: String,
}

/// A profile assigned to a segment.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct InterfaceAssignment {
    /// The interface's id.
    #[serde(alias = "name", deserialize_with = "lenient::text")]
    pub interface: String,
    /// The profile.
    #[serde(deserialize_with = "lenient::text")]
    pub profile: String,
}

/// The upstream rate limits of one interface.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct UpstreamLimit {
    /// The interface's id.
    #[serde(alias = "name", deserialize_with = "lenient::text")]
    pub interface: String,
    /// The limit of the incoming direction.
    #[serde(deserialize_with = "opt_rate")]
    pub input: Option<Rate>,
    /// The limit of the outgoing direction.
    #[serde(deserialize_with = "opt_rate")]
    pub output: Option<Rate>,
}

/// The assignments of application filter profiles.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Assignments {
    /// The profiles assigned to clients.
    pub hosts: Vec<HostAssignment>,
    /// The profiles assigned to segments.
    pub interfaces: Vec<InterfaceAssignment>,
}

/// Everything `ntce` configures.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Configuration {
    /// `IntelliQoS`.
    pub qos: Qos,
    /// Whether the analyser's statistics are switched off.
    pub stats_disabled: bool,
    /// Whether the analyser watches its own memory use.
    pub memory_watcher: bool,
    /// Whether the analyser logs for debugging.
    pub debug: bool,
    /// The upstream rate limits.
    pub upstream: Vec<UpstreamLimit>,
    /// The application filter profiles.
    pub profiles: Vec<Profile>,
    /// Who the profiles are assigned to.
    pub assignments: Assignments,
}

/// Reads the `ntce` configuration.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(super) async fn read(router: &RouterCtx) -> Result<Configuration> {
    let nodes = rc_nodes::read(router, &[("ntce", json!({}))]).await?;
    let [node] = nodes.as_slice() else {
        return Err(DomainError::InvalidResponse);
    };
    Configuration::decode(router.client.log_id(), node.as_ref())
}
