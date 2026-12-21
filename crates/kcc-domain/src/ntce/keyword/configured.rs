//! What the router's `ip hotspot filter` configuration holds: the keyword filter profiles,
//! who they are assigned to, the keyword groups, and whether the component is installed.
//!
//! Assumed (not captured: the capture router has no keyword filter component, its `show rc
//! ip hotspot` holds only `auto-register`, `host[]` and `policy[]`): `ip.hotspot.filter.profile`
//! as a map keyed by profile name (or a list of rows) of `{description, object-group,
//! schedule, enable}`, `filter.assign.host[]` rows `{host, profile}` and
//! `filter.assign.interface[]` rows `{interface, profile}`, by the catalog's argument names and
//! the shape of the application filter. The keyword groups are `object-group.fqdn-keyword`
//! and `object-group.fqdn`, each a map keyed by name of `{description, include[]}`, as the
//! captured `object-group.fqdn`.
//!
//! A text member also takes a number, a flag the text `true` or `false`, a list a single
//! entry and a map of entries a list of rows naming themselves; any other shape fails the
//! read with its path, never a value.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::{
    DomainError, Result, RouterCtx, components, decode, dns::configured::FqdnList, lenient,
    rc_nodes,
};

/// The component that provides the keyword filter.
pub const COMPONENT: &str = "keyword-filter";

/// One keyword filter profile.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Profile {
    /// The profile's name.
    #[serde(deserialize_with = "lenient::text")]
    pub name: String,
    /// The profile's description.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub description: Option<String>,
    /// The keyword group the profile blocks.
    #[serde(alias = "object-group", deserialize_with = "lenient::opt_text")]
    pub object_group: Option<String>,
    /// The schedule during which the profile applies.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub schedule: Option<String>,
    /// Whether the profile is switched on.
    #[serde(alias = "enable", deserialize_with = "lenient::boolean")]
    pub enabled: bool,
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

/// Who the keyword filter profiles are assigned to.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Assignments {
    /// The profiles assigned to clients.
    pub hosts: Vec<HostAssignment>,
    /// The profiles assigned to segments.
    pub interfaces: Vec<InterfaceAssignment>,
}

/// Everything the keyword filter configures.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct Configuration {
    /// Whether the router has the keyword filter component installed.
    pub installed: bool,
    /// The profiles.
    pub profiles: Vec<Profile>,
    /// Who they are assigned to.
    pub assignments: Assignments,
    /// The keyword groups a profile can name: `object-group fqdn-keyword` and `object-group
    /// fqdn`, each by its name.
    pub groups: Vec<FqdnList>,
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
    /// Who they are assigned to; `null` once nothing is left under it.
    assign: Option<Assign>,
}

/// The rows `value` holds, decoded as `T`, none when it is absent.
///
/// # Errors
///
/// Returns [`DomainError::UnreadableAnswer`] naming the first member that does not fit.
fn rows<T>(router: &str, resource: &str, value: &Value, key: &str) -> Result<Vec<T>>
where
    T: DeserializeOwned,
{
    if value.is_null() {
        return Ok(Vec::new());
    }
    decode::value(router, resource, &lenient::keyed::or_rows(value, key))
}

/// The configuration of the `ip` node `ip` and the keyword groups `groups` of `show rc`, read
/// from the router logged as `router`; an absent or `null` node is an empty configuration.
///
/// # Errors
///
/// Returns [`DomainError::UnreadableAnswer`] naming the first member that does not fit, by
/// path.
fn decoded(
    router: &str,
    installed: bool,
    ip: Option<&Value>,
    groups: &[Option<Value>],
) -> Result<Configuration> {
    let hotspot = ip
        .and_then(|tree| tree.pointer("/hotspot/filter"))
        .filter(|found| !found.is_null());
    let filter: Filter = match hotspot {
        Some(found) => decode::value(router, "show rc ip hotspot filter", found)?,
        None => Filter::default(),
    };
    let assign = filter.assign.unwrap_or_default();
    let mut listed = Vec::new();
    for (answer, kind) in groups.iter().zip(["fqdn-keyword", "fqdn"]) {
        let found = answer.as_ref().and_then(|tree| tree.get(kind));
        if let Some(value) = found {
            listed.extend(rows::<FqdnList>(
                router,
                "show rc object-group",
                value,
                "name",
            )?);
        }
    }
    Ok(Configuration {
        installed,
        profiles: rows(
            router,
            "show rc ip hotspot filter profile",
            &filter.profile,
            "name",
        )?,
        assignments: Assignments {
            hosts: rows(
                router,
                "show rc ip hotspot filter assign host",
                &assign.host,
                "host",
            )?,
            interfaces: rows(
                router,
                "show rc ip hotspot filter assign interface",
                &assign.interface,
                "interface",
            )?,
        },
        groups: listed,
    })
}

/// Reads the keyword filter configuration.
///
/// # Errors
///
/// Returns an error when the router request fails or its answer does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
pub(super) async fn read(router: &RouterCtx) -> Result<Configuration> {
    let installed = components::read_components(router)
        .await?
        .iter()
        .any(|row| row.name.as_deref() == Some(COMPONENT) && row.installed == Some(true));
    let nodes = rc_nodes::read(
        router,
        &[
            ("ip", json!({"hotspot": {"filter": {}}})),
            ("object-group", json!({"fqdn-keyword": {}})),
            ("object-group", json!({"fqdn": {}})),
        ],
    )
    .await?;
    let [ip, keywords, domains] = nodes.as_slice() else {
        return Err(DomainError::InvalidResponse);
    };
    decoded(
        router.client.log_id(),
        installed,
        ip.as_ref(),
        &[keywords.clone(), domains.clone()],
    )
}
