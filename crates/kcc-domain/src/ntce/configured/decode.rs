//! Decoding of the `ntce` node of `show rc`: the members of the node, the rows of a list in
//! each shape a router may print it, and the names of a profile's rules.

use core::result::Result as CoreResult;

use serde::{
    Deserialize, Deserializer,
    de::{DeserializeOwned, Error as _, Unexpected},
};
use serde_json::Value;

use super::{Assignments, Configuration, Qos};
use crate::{Result, decode, lenient};

/// An object member the router prints as `null` once nothing is left under it, as its default.
///
/// # Errors
///
/// Returns the member's own error for a value that is neither `null` nor what it decodes.
fn or_default<'de, D, T>(deserializer: D) -> CoreResult<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// `stats{disable}`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Stats {
    /// Whether the statistics are switched off.
    #[serde(deserialize_with = "lenient::boolean")]
    disable: bool,
}

/// `filter.assign`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Assign {
    /// The client assignments.
    host: Value,
    /// The segment assignments.
    interface: Value,
}

/// `filter`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Filter {
    /// The profiles.
    profile: Value,
    /// Who they are assigned to.
    #[serde(deserialize_with = "or_default")]
    assign: Assign,
}

/// `upstream`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Upstream {
    /// The limits by interface.
    #[serde(rename = "rate-limit")]
    rate_limit: Value,
}

/// The `ntce` node of `show rc`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Node {
    /// `IntelliQoS`.
    #[serde(deserialize_with = "or_default")]
    qos: Qos,
    /// The statistics switch.
    #[serde(deserialize_with = "or_default")]
    stats: Stats,
    /// The memory watcher.
    #[serde(rename = "memory-watcher", deserialize_with = "lenient::boolean")]
    memory_watcher: bool,
    /// The debug switch.
    #[serde(deserialize_with = "lenient::boolean")]
    debug: bool,
    /// The application filter.
    #[serde(deserialize_with = "or_default")]
    filter: Filter,
    /// The upstream rate limits.
    #[serde(deserialize_with = "or_default")]
    upstream: Upstream,
}

/// The rows of a list the router may give as a list, as one row, as `{}` or as a map keyed
/// by `key`: an object whose members are all objects is a map of rows, any other object is one
/// row.
fn rows_keyed(value: &Value, key: &str) -> Value {
    match value {
        Value::Object(members) if !members.is_empty() && members.values().all(Value::is_object) => {
            lenient::keyed_rows(value, key)
        }
        Value::Object(_)
        | Value::Null
        | Value::Bool(_)
        | Value::Number(_)
        | Value::String(_)
        | Value::Array(_) => lenient::rows(value),
    }
}

/// The rows `value` holds, decoded as `T`, none when it is absent.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not fit.
fn decoded<T>(router: &str, resource: &str, value: &Value, key: &str) -> Result<Vec<T>>
where
    T: DeserializeOwned,
{
    if value.is_null() {
        return Ok(Vec::new());
    }
    decode::value(router, resource, &rows_keyed(value, key))
}

impl Configuration {
    /// The configuration of the `ntce` node `node` of `show rc`, read from the router logged
    /// as `router`; an absent or `null` node is an empty configuration.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not
    /// fit, by path.
    pub(crate) fn decode(router: &str, node: Option<&Value>) -> Result<Self> {
        let parsed: Node = match node.filter(|found| !found.is_null()) {
            Some(found) => decode::value(router, "show rc ntce", found)?,
            None => Node::default(),
        };
        let filter = parsed.filter;
        Ok(Self {
            qos: parsed.qos,
            stats_disabled: parsed.stats.disable,
            memory_watcher: parsed.memory_watcher,
            debug: parsed.debug,
            upstream: decoded(
                router,
                "show rc ntce upstream rate-limit",
                &parsed.upstream.rate_limit,
                "interface",
            )?,
            profiles: decoded(
                router,
                "show rc ntce filter profile",
                &filter.profile,
                "name",
            )?,
            assignments: Assignments {
                hosts: decoded(
                    router,
                    "show rc ntce filter assign host",
                    &filter.assign.host,
                    "host",
                )?,
                interfaces: decoded(
                    router,
                    "show rc ntce filter assign interface",
                    &filter.assign.interface,
                    "interface",
                )?,
            },
        })
    }
}

/// The names of a profile member: texts or objects holding the name, one as a list of one,
/// `null` as none.
///
/// # Errors
///
/// Returns a value-free `invalid_type` naming the kind of the first entry that is neither.
pub(super) fn names<'de, D>(deserializer: D) -> CoreResult<Vec<String>, D::Error>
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
            let name = match item {
                Value::Object(members) => members
                    .get("name")
                    .or_else(|| members.get("application"))
                    .or_else(|| members.get("group"))
                    .or_else(|| members.get("id")),
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::String(_)
                | Value::Array(_) => Some(item),
            };
            name.and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| {
                    D::Error::invalid_type(
                        Unexpected::Other("an entry without a text name"),
                        &"a name",
                    )
                })
        })
        .collect()
}
