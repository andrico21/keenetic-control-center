//! The IPv6 pinholes that UPnP clients opened, as `show upnp pinhole` lists them.
//!
//! KN-1811 on 5.1.10 answers an `entry` list whose rows name the host `address`, the `port`
//! (a number), the `protocol`, the `interface`, the client's `description`, the `policy` and
//! the `packets` and `bytes` the pinhole has passed. An empty table is `{}`.

use alloc::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Result, RouterCtx, decode, lenient, read_show};

/// One UPnP-created IPv6 pinhole.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct UpnpPinhole {
    /// The transport protocol.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub protocol: Option<String>,
    /// The address of the host the pinhole leads to.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub address: Option<String>,
    /// The port.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub port: Option<u64>,
    /// The interface the pinhole is on.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub interface: Option<String>,
    /// The client's description.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub description: Option<String>,
    /// What the router does with matching traffic.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub policy: Option<String>,
    /// How many packets the pinhole has passed.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub packets: Option<u64>,
    /// How many bytes the pinhole has passed.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub bytes: Option<u64>,
    /// The router's own number of the entry.
    #[serde(deserialize_with = "lenient::opt_number")]
    pub index: Option<u64>,
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Reads the pinholes UPnP clients opened.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Vec<UpnpPinhole>> {
    let answer: Value = read_show(&router.client, &["show", "upnp", "pinhole"]).await?;
    decode::value(
        router.client.log_id(),
        "show upnp pinhole",
        &lenient::listed(&answer),
    )
}
