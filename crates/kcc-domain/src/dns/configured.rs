//! The DNS entries a router keeps in its running configuration, decoded from the trees
//! [`super::read_configuration`] returns: domain lists, static records and routes by
//! domain list.
//!
//! Captured on KN-1811 5.1.10: `object-group.fqdn` is a map keyed by list name of
//! `{description, include[{address}]}` (`exclude` is read the same way), and
//! `dns-proxy.route[]` rows are `{group, interface, gateway, auto, reject, comment, index}`
//! with the flags as booleans and the rest as text. Assumed, by the catalog's argument
//! names: `ip.host[]` rows `{domain, address}`. A text member also takes a number, a flag
//! the text `true`/`false`, a list a single entry, and a map of entries a list of rows
//! naming themselves; any other shape fails the read with its path, never a value.

use core::result::Result as CoreResult;

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, Error as _, Unexpected},
};
use serde_json::Value;

use super::DnsConfiguration;
use crate::{Result, decode, lenient};

/// One domain list (`object-group fqdn`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct FqdnList {
    /// List name.
    #[serde(deserialize_with = "lenient::text")]
    pub name: String,
    /// Description, when set.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    pub description: Option<String>,
    /// Included domain patterns, in the router's order.
    #[serde(default, deserialize_with = "entries")]
    pub include: Vec<String>,
    /// Excluded domain patterns, in the router's order.
    #[serde(default, deserialize_with = "entries")]
    pub exclude: Vec<String>,
}

/// One static DNS record (`ip host`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct StaticRecord {
    /// Domain name.
    #[serde(alias = "name", deserialize_with = "lenient::text")]
    pub domain: String,
    /// Resolved address.
    #[serde(deserialize_with = "lenient::text")]
    pub address: String,
}

/// One route of a domain list (`dns-proxy route object-group`).
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct ListRoute {
    /// Domain list name.
    #[serde(deserialize_with = "lenient::text")]
    pub group: String,
    /// Egress interface, when set.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    pub interface: Option<String>,
    /// Gateway address, when set.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    pub gateway: Option<String>,
    /// Whether the route carries `auto`.
    #[serde(default, deserialize_with = "lenient::boolean")]
    pub auto: bool,
    /// Whether the route carries `reject`.
    #[serde(default, deserialize_with = "lenient::boolean")]
    pub reject: bool,
    /// The router's comment, when it keeps one.
    #[serde(default, deserialize_with = "lenient::opt_text")]
    pub comment: Option<String>,
}

/// Whether a content filter is a profile or a preset.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub enum FilterKind {
    /// A filter profile.
    Profile,
    /// A filter preset.
    Preset,
}

impl FilterKind {
    /// The router's word for the kind: `profile` or `preset`.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Profile => "profile",
            Self::Preset => "preset",
        }
    }

    /// The kind the router word `word` names.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        [Self::Profile, Self::Preset]
            .into_iter()
            .find(|kind| kind.word() == word)
    }
}

/// The content filter assigned to one interface (`dns-proxy filter assign interface`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct FilterAssignment {
    /// The interface.
    pub interface: String,
    /// Whether a profile or a preset is assigned.
    pub kind: FilterKind,
    /// The profile or preset name.
    pub name: String,
}

/// One assignment row: the interface, and the profile or preset named under its own key
/// (assumed from the captured host rows `{host, preset}`).
#[derive(Deserialize)]
struct AssignmentRow {
    /// The interface.
    #[serde(deserialize_with = "lenient::text")]
    interface: String,
    /// The profile or preset name.
    #[serde(
        alias = "profile",
        alias = "preset",
        deserialize_with = "lenient::text"
    )]
    name: String,
}

/// The content filters assigned to interfaces in the `dns-proxy` node of `show rc`, profiles
/// first, read from the router logged as `router`; none when the node or the members are
/// absent.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not
/// fit, by path.
#[inline]
pub fn interface_filters(router: &str, dns_proxy: Option<&Value>) -> Result<Vec<FilterAssignment>> {
    let assigned = dns_proxy
        .and_then(|proxy| proxy.get("filter"))
        .and_then(|filter| filter.get("assign"))
        .and_then(|assign| assign.get("interface"));
    let mut found = Vec::new();
    for (member, kind) in [
        ("profile", FilterKind::Profile),
        ("preset", FilterKind::Preset),
    ] {
        let resource = format!("show rc dns-proxy filter assign interface {member}");
        let listed: Vec<AssignmentRow> = rows(
            router,
            &resource,
            assigned.and_then(|node| node.get(member)).cloned(),
        )?;
        found.extend(listed.into_iter().map(|row| FilterAssignment {
            interface: row.interface,
            kind,
            name: row.name,
        }));
    }
    Ok(found)
}

/// The domain lists of `configuration`, read from the router logged as `router`.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not
/// fit, by path.
#[inline]
pub fn lists(router: &str, configuration: &DnsConfiguration) -> Result<Vec<FqdnList>> {
    let fqdn = configuration
        .object_group
        .as_ref()
        .and_then(|groups| groups.get("fqdn"));
    rows(
        router,
        "show rc object-group fqdn",
        fqdn.map(|map| lenient::keyed_rows(map, "name")),
    )
}

/// The static records of `configuration`, read from the router logged as `router`.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not
/// fit, by path.
#[inline]
pub fn records(router: &str, configuration: &DnsConfiguration) -> Result<Vec<StaticRecord>> {
    let host = configuration.ip.as_ref().and_then(|ip| ip.get("host"));
    rows(
        router,
        "show rc ip host",
        host.map(|map| lenient::keyed_rows(map, "domain")),
    )
}

/// The routes by domain list of `configuration`, read from the router logged as `router`.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not
/// fit, by path.
#[inline]
pub fn routes(router: &str, configuration: &DnsConfiguration) -> Result<Vec<ListRoute>> {
    let route = configuration
        .dns_proxy
        .as_ref()
        .and_then(|proxy| proxy.get("route"));
    rows(router, "show rc dns-proxy route", route.cloned())
}

/// The rows of `value`: a list, one object as the only row, none when absent.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first value that does not
/// fit `T`.
fn rows<T>(router: &str, resource: &str, value: Option<Value>) -> Result<Vec<T>>
where
    T: DeserializeOwned,
{
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(single @ Value::Object(_)) => {
            decode::value(router, resource, &Value::Array(vec![single]))
        }
        Some(other) => decode::value(router, resource, &other),
    }
}

/// The domain patterns of a list member: texts or `{address}` objects, a single one as a
/// list of one, `null` as none.
///
/// # Errors
///
/// Returns a value-free `invalid_type` naming the kind of the first entry that is neither.
fn entries<'de, D>(deserializer: D) -> CoreResult<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let items = match Value::deserialize(deserializer)? {
        Value::Null => return Ok(Vec::new()),
        Value::Array(items) => items,
        single @ (Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Object(_)) => {
            vec![single]
        }
    };
    items
        .iter()
        .map(|item| {
            let address = match item {
                Value::Object(members) => members.get("address"),
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::String(_)
                | Value::Array(_) => Some(item),
            };
            address
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| D::Error::invalid_type(Unexpected::Other(kind(item)), &ENTRY))
        })
        .collect()
}

/// Words of the entry rejection.
const ENTRY: &str = "a domain or an object with its text address";

/// The JSON kind of `value`, never its content.
const fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object without a text address",
    }
}
