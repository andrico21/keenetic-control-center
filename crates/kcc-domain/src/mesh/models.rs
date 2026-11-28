//! Tolerant mesh response models.

use alloc::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Tolerant mesh member.
///
/// The 5.1 routers name the identifier `cid` and the name `known-host`; both read into
/// `id` and `name`, which keep their output names.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Member {
    /// Stable member id.
    #[serde(alias = "cid")]
    pub id: Option<String>,
    /// Operator-visible name; the model when the router reports no name.
    #[serde(alias = "known-host")]
    pub name: Option<String>,
    /// Member MAC address.
    pub mac: Option<String>,
    /// Whether the member is online; 5.1.10 does not report it.
    pub online: Option<bool>,
    /// Member model name.
    pub model: Option<String>,
    /// Member role, such as `extender`.
    pub mode: Option<String>,
    /// Member IP address.
    pub ip: Option<String>,
    /// Installed firmware version.
    pub fw: Option<String>,
    /// Number of clients associated with the member.
    pub associations: Option<u32>,
    /// Whether the member reaches the internet.
    #[serde(rename = "internet-available")]
    pub internet_available: Option<bool>,
    /// Unmodelled member fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Tolerant mesh association.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Association {
    /// Mesh member id.
    pub member: Option<String>,
    /// Associated client MAC address.
    pub mac: Option<String>,
    /// Connected interface.
    pub interface: Option<String>,
    /// Unmodelled association fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
