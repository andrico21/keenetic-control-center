//! The filters assigned to clients (`dns-proxy filter assign host preset|profile`).
//!
//! Captured on KN-1811 5.1.10 (`show rc dns-proxy`): `filter.assign.host` is an object whose
//! `preset` member lists the rows `{host, preset}`; the `profile` rows `{host, profile}` are
//! assumed by the catalog's argument names, and the earlier assumed shape (one list of rows
//! naming either) still decodes. A removal names the client's MAC address and the kind of
//! filter, and is read back by the row of that client and kind.

use kcc_app::workflow::VerificationSpec;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{DnsChange, DnsConfiguration, entries::resource};
use crate::{Result, RouterCtx, decode, lenient};

/// How many other clients' rows the read-back of a removal keeps an eye on.
const NEIGHBOURS: usize = 4;

/// Whether a client's filter is one of the router's presets or one of its own profiles.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum HostFilterKind {
    /// A preset of the router (`filter assign host preset`).
    Preset,
    /// A profile the user created (`filter assign host profile`).
    Profile,
}

/// One client and the filter assigned to it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct HostFilter {
    /// The client's MAC address, as the router lists it.
    pub host: String,
    /// Whether the filter is a preset or a profile.
    pub kind: HostFilterKind,
    /// The preset's or profile's name.
    pub name: String,
}

/// One row of an assignment list.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Row {
    /// The client.
    #[serde(deserialize_with = "lenient::opt_text")]
    host: Option<String>,
    /// The preset, in a row of the `preset` list.
    #[serde(deserialize_with = "lenient::opt_text")]
    preset: Option<String>,
    /// The profile, in a row of the `profile` list.
    #[serde(deserialize_with = "lenient::opt_text")]
    profile: Option<String>,
}

/// The filters assigned to clients in `configuration`, read from the router logged as
/// `router`, in the router's order: presets first.
///
/// # Errors
///
/// Returns [`crate::DomainError::UnreadableAnswer`] naming the first member that does not
/// fit, by path.
#[inline]
pub fn host_filters(router: &str, configuration: &DnsConfiguration) -> Result<Vec<HostFilter>> {
    let Some(assigned) = configuration
        .dns_proxy
        .as_ref()
        .and_then(|proxy| proxy.pointer("/filter/assign/host"))
    else {
        return Ok(Vec::new());
    };
    let lists: Vec<Value> = match assigned {
        Value::Object(members) => ["preset", "profile"]
            .into_iter()
            .filter_map(|member| members.get(member).cloned())
            .collect(),
        other @ (Value::Null
        | Value::Bool(_)
        | Value::Number(_)
        | Value::String(_)
        | Value::Array(_)) => vec![other.clone()],
    };
    let mut found = Vec::new();
    for list in lists {
        let rows: Vec<Row> = decode::value(
            router,
            "show rc dns-proxy filter assign host",
            &lenient::rows(&list),
        )?;
        for row in rows {
            let named = match (row.preset, row.profile) {
                (Some(preset), None) => Some((HostFilterKind::Preset, preset)),
                (None, Some(profile)) => Some((HostFilterKind::Profile, profile)),
                (Some(_), Some(_)) | (None, None) => None,
            };
            if let (Some(host), Some((kind, name))) = (row.host, named) {
                found.push(HostFilter { host, kind, name });
            }
        }
    }
    Ok(found)
}

/// Reads the filters assigned to clients.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the read is named after the client filters it returns, like the reads of the other domain modules"
)]
pub async fn read_host_filters(router: &RouterCtx) -> Result<Vec<HostFilter>> {
    let configuration = super::read_configuration(router).await?;
    host_filters(router.client.log_id(), &configuration)
}

/// The read-back that the first few client filters other than the one `change` removes are
/// still assigned.
///
/// A removal of one client's row must not take another's. None for a change that removes no
/// client's filter.
///
/// # Errors
///
/// Returns the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn neighbour_checks(
    router: &RouterCtx,
    change: &DnsChange,
) -> Result<Vec<VerificationSpec>> {
    let (host, kind, name) = if let DnsChange::RemoveAssignHostPreset { host, preset } = change {
        (host, HostFilterKind::Preset, preset)
    } else if let DnsChange::RemoveAssignHostProfile { host, profile } = change {
        (host, HostFilterKind::Profile, profile)
    } else {
        return Ok(Vec::new());
    };
    Ok(read_host_filters(router)
        .await?
        .into_iter()
        .filter(|row| !(row.host == *host && row.kind == kind && row.name == *name))
        .take(NEIGHBOURS)
        .map(|row| {
            let member = match row.kind {
                HostFilterKind::Preset => "preset",
                HostFilterKind::Profile => "profile",
            };
            VerificationSpec::holding(
                resource(&["dns-proxy"]),
                format!("/filter/assign/host/{member}"),
                json!({ "host": row.host, member: row.name }),
            )
        })
        .collect())
}
