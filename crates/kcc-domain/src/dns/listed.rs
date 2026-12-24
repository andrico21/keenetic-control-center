//! The preconditions of the DNS changes that name a row: what the router must list, or not
//! list, before the change is sent.

use super::{
    DnsChange, configured,
    configured::FilterKind,
    host_filters::{HostFilterKind, host_filters, neighbour_checks},
    plan_change, profiles, require_listed,
};
use crate::{ChangeOp, DomainError, Result, RouterCtx};

/// What a change needs the router to list, or not to list, before it is sent.
enum Need<'change> {
    /// A custom filter profile nothing is assigned, by name.
    Profile(&'change str),
    /// A static record by domain and address.
    Record(&'change str, &'change str),
    /// A domain list by name.
    List(&'change str),
    /// A list entry: the list, whether it is excluded, the domain.
    Member(&'change str, bool, &'change str),
    /// A route by list and interface.
    Route(&'change str, Option<&'change str>),
    /// The content filter assigned to an interface, a profile or a preset, and the name the
    /// caller expects it to have.
    Filter(FilterKind, &'change str, Option<&'change str>),
    /// A client's assigned preset (`false`) or profile (`true`), by name.
    HostFilter(&'change str, bool, &'change str),
}

/// What `change` needs the router to list, or not to list, and whether it is a removal; `None`
/// for a change that passes unread.
fn needed(change: &DnsChange) -> Option<(Need<'_>, bool)> {
    if let DnsChange::RemoveFilterProfile { name } = change {
        Some((Need::Profile(name), true))
    } else if let DnsChange::RemoveStaticHost { domain, address } = change {
        Some((Need::Record(domain, address), true))
    } else if let DnsChange::RemoveFqdnGroup { name } = change {
        Some((Need::List(name), true))
    } else if let DnsChange::FqdnGroup { name } = change {
        Some((Need::List(name), false))
    } else if let DnsChange::RemoveFqdnInclude { name, address } = change {
        Some((Need::Member(name, false, address), true))
    } else if let DnsChange::RemoveFqdnExclude { name, address } = change {
        Some((Need::Member(name, true, address), true))
    } else if let DnsChange::RemoveRoute { group, interface } = change {
        Some((Need::Route(group, Some(interface)), true))
    } else if let DnsChange::RemoveAssignHostPreset { host, preset } = change {
        Some((Need::HostFilter(host, false, preset), true))
    } else if let DnsChange::RemoveAssignHostProfile { host, profile } = change {
        Some((Need::HostFilter(host, true, profile), true))
    } else if let DnsChange::Route(route) = change {
        Some((Need::Route(&route.group, route.interface.as_deref()), false))
    } else if let DnsChange::RemoveAssignInterfaceProfile { interface, profile } = change {
        Some((
            Need::Filter(FilterKind::Profile, interface, profile.as_deref()),
            true,
        ))
    } else if let DnsChange::RemoveAssignInterfacePreset { interface, preset } = change {
        Some((
            Need::Filter(FilterKind::Preset, interface, preset.as_deref()),
            true,
        ))
    } else {
        None
    }
}

/// Refuses a removal whose row the router does not list and an addition of a domain list
/// or route it already lists; any other change passes unread.
///
/// It returns the change with the client in the router's own spelling: the removal of a
/// client's filter names the row, so the line and its read-back carry what the router holds.
/// The interface of a content-filter assignment is checked where it is spelled, by
/// `interface::spelled`.
///
/// # Errors
///
/// Returns [`DomainError::DnsEntryAbsent`], [`DomainError::DnsEntryExists`], and the
/// read's error when the router cannot be read or its rows do not decode.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(super) async fn listed(router: &RouterCtx, change: &DnsChange) -> Result<DnsChange> {
    let Some((need, removal)) = needed(change) else {
        return Ok(change.clone());
    };
    let configuration = super::read_configuration(router).await?;
    let log = router.client.log_id();
    let mut spelled = None;
    let found = match need {
        Need::Profile(name) => profiles::removable(log, &configuration, name).map(|()| true)?,
        Need::Record(domain, address) => configured::records(log, &configuration)?
            .iter()
            .any(|record| record.domain == domain && record.address == address),
        Need::List(name) => configured::lists(log, &configuration)?
            .iter()
            .any(|list| list.name == name),
        Need::Member(name, excluded, address) => configured::lists(log, &configuration)?
            .iter()
            .filter(|list| list.name == name)
            .any(|list| {
                let entries = if excluded {
                    &list.exclude
                } else {
                    &list.include
                };
                entries.iter().any(|entry| entry == address)
            }),
        Need::Route(group, interface) => configured::routes(log, &configuration)?
            .iter()
            .any(|route| route.group == group && route.interface.as_deref() == interface),
        Need::Filter(kind, interface, name) => {
            configured::interface_filters(log, configuration.dns_proxy.as_ref())?
                .iter()
                .any(|row| {
                    row.kind == kind
                        && row.interface == interface
                        && name.is_none_or(|wanted| row.name == wanted)
                })
        }
        Need::HostFilter(host, profile, name) => {
            let wanted = if profile {
                HostFilterKind::Profile
            } else {
                HostFilterKind::Preset
            };
            let rows = host_filters(log, &configuration)?;
            spelled = rows
                .iter()
                .find(|row| {
                    row.kind == wanted && row.name == name && row.host.eq_ignore_ascii_case(host)
                })
                .map(|row| row.host.clone());
            spelled.is_some()
        }
    };
    match (removal, found) {
        (true, false) => Err(DomainError::DnsEntryAbsent),
        (false, true) => Err(DomainError::DnsEntryExists),
        (true, true) | (false, false) => Ok(match (change, spelled) {
            (DnsChange::RemoveAssignHostPreset { host: _, preset }, Some(host)) => {
                DnsChange::RemoveAssignHostPreset {
                    host,
                    preset: preset.clone(),
                }
            }
            (DnsChange::RemoveAssignHostProfile { host: _, profile }, Some(host)) => {
                DnsChange::RemoveAssignHostProfile {
                    host,
                    profile: profile.clone(),
                }
            }
            (_, _) => change.clone(),
        }),
    }
}

/// Checks `change` against the router as [`super::require_listed`] does and plans the change it
/// returns.
///
/// A removal of a client's filter also reads back that the first few other clients' rows are
/// as they were.
///
/// # Errors
///
/// As [`super::require_listed`] and [`plan_change`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
pub async fn plan(router: &RouterCtx, change: &DnsChange) -> Result<ChangeOp> {
    let spelled = require_listed(router, change).await?;
    let mut operation = plan_change(router, &spelled)?;
    operation
        .verify
        .extend(neighbour_checks(router, &spelled).await?);
    operation
        .verify
        .extend(profiles::neighbour_checks(router, &spelled).await?);
    Ok(operation)
}
