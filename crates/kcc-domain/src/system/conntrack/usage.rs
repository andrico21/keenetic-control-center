//! The connections the router tracks now, as `show ip conntrack lockout` counts them.
//!
//! Evidence: a KN-1811 on 5.1.10 reports `usage.public` only (run-10 capture), a NC-1812 on
//! 5.2.2 `usage.{public-count, private-count, total-count}` (run-11 capture). Public
//! connections are those established from outside, private ones from the home network
//! (vendor help for the router's System Security page).

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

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

/// Reads the `usage` member; one of another kind (a string, a count under both its names)
/// is not reported rather than failing the read it belongs to.
///
/// # Errors
///
/// Returns the deserializer's error when it holds no JSON value.
pub(super) fn lenient<'de, D>(deserializer: D) -> Result<Option<Usage>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Usage::deserialize(Value::deserialize(deserializer)?).ok())
}
