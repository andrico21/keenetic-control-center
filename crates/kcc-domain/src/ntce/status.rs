//! The analyser's own counters: what `show ntce status` reports.
//!
//! Captured on KN-1811 5.1.10: `accounter{applications-events, groups-events, memory{...}}`,
//! `database{applications, attributes, groups, hosts, memory{..., limit, total}}` and
//! `event{count, memory{total}}`, every member a number. A member the router leaves out is
//! `None`.

use serde::{Deserialize, Serialize};

use crate::{Result, RouterCtx, lenient, read_show};

/// The memory the analyser holds, in bytes, by what it holds it for.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Memory {
    /// Bytes held for application events.
    #[serde(
        alias = "applications-events",
        deserialize_with = "lenient::opt_number"
    )]
    pub application_events: Option<u64>,
    /// Bytes held for group events.
    #[serde(alias = "groups-events", deserialize_with = "lenient::opt_number")]
    pub group_events: Option<u64>,
    /// Bytes held for applications.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub applications: Option<u64>,
    /// Bytes held for attributes.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub attributes: Option<u64>,
    /// Bytes held for groups.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub groups: Option<u64>,
    /// The most bytes the database may hold.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub limit: Option<u64>,
    /// Bytes held in all.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub total: Option<u64>,
}

/// The event counters of one part of the analyser.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Counters {
    /// How many application events the part holds.
    #[serde(
        alias = "applications-events",
        deserialize_with = "lenient::opt_number"
    )]
    pub application_events: Option<u64>,
    /// How many group events the part holds.
    #[serde(alias = "groups-events", deserialize_with = "lenient::opt_number")]
    pub group_events: Option<u64>,
    /// How many events the part holds.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub count: Option<u64>,
    /// How many applications the database holds.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub applications: Option<u64>,
    /// How many attributes the database holds.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub attributes: Option<u64>,
    /// How many groups the database holds.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub groups: Option<u64>,
    /// How many clients the database holds.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub hosts: Option<u64>,
    /// What the part's memory is held for.
    pub memory: Memory,
}

/// What `show ntce status` reports.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Status {
    /// The event accounter.
    pub accounter: Counters,
    /// The application database.
    pub database: Counters,
    /// The event store.
    pub event: Counters,
}

/// Reads the analyser's counters.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only request; cancellation changes nothing on the router.
pub(super) async fn read(router: &RouterCtx) -> Result<Status> {
    read_show(&router.client, &["show", "ntce", "status"]).await
}
