//! Tolerant mesh response models.

use alloc::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::lenient;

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

/// The rows of a mesh list answer.
///
/// A bare list stays, `{}` (none) becomes an empty list and an object whose only member
/// is a list becomes that list. Anything else is returned unchanged for the decoder to
/// refuse.
pub(crate) fn listed(answer: &Value) -> Value {
    let envelope = answer
        .as_object()
        .filter(|members| members.len() == 1)
        .and_then(|members| members.iter().next())
        .filter(|(_, inner)| inner.is_array())
        .map_or("", |(field, _)| field.as_str());
    lenient::unwrap_envelope(answer, envelope)
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn lists_come_bare_empty_or_in_one_envelope() {
        let rows = json!([{"cid": "a"}]);
        assert_eq!(listed(&rows), rows);
        assert_eq!(listed(&json!({})), json!([]));
        assert_eq!(listed(&json!({"station": rows.clone()})), rows);
        let two = json!({"station": [], "other": []});
        assert_eq!(listed(&two), two);
        let one_object = json!({"station": {"cid": "a"}});
        assert_eq!(listed(&one_object), one_object);
    }
}
