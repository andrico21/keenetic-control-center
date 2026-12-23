//! The connections the router tracks now, as `show ip conntrack lockout` counts them.
//!
//! Evidence: a KN-1811 on 5.1.10 reports `usage.public` only (run-10 capture), a NC-1812 on
//! 5.2.2 `usage.{public-count, private-count, total-count}` (run-11 capture). Public
//! connections are those established from outside, private ones from the home network
//! (vendor help for the router's System Security page).

use serde::{Deserialize, Serialize};

use crate::lenient;

/// The tracked connections; a count the router does not report is `None`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Usage {
    /// Connections established from outside.
    #[serde(
        rename(deserialize = "public-count"),
        alias = "public",
        deserialize_with = "lenient::opt_number"
    )]
    pub public: Option<u64>,
    /// Connections established from the home network.
    #[serde(
        rename(deserialize = "private-count"),
        deserialize_with = "lenient::opt_number"
    )]
    pub private: Option<u64>,
    /// All tracked connections.
    #[serde(
        rename(deserialize = "total-count"),
        deserialize_with = "lenient::opt_number"
    )]
    pub total: Option<u64>,
}
