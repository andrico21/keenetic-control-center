//! The `kcc_dns_write` changes of static records, domain lists and routes by domain list:
//! a route added, and each of them removed.

use kcc_domain::dns::{DnsChange, DnsRoute};

use super::{DnsInput, owned, text};
use crate::McpFailure;

/// The record, list or route change of `input`, or `None` for another operation.
///
/// A `static_host` removal names the domain (`name`) and the address; a `fqdn_group`
/// removal the group (`name`), and with `address` one of its domains (`enabled: false`
/// for an excluded one); a `route` the group (`name`), and for its removal the
/// `interface` the router lists it with; a `filter_profile` removal with only a `name` takes
/// that custom profile off, and otherwise takes the content filter
/// of an `interface` off, a profile when the call carries `profile` and a preset when it
/// carries `preset`; the router must list that name for the interface.
///
/// # Errors
///
/// Returns [`McpFailure::InvalidArguments`] when a needed argument is missing or too long,
/// and for a removal of a whole group that also carries `enabled`, `description` or `value`:
/// only a bare removal takes the group and its domains off.
pub(super) fn entry(input: &DnsInput) -> Result<Option<DnsChange>, McpFailure> {
    let name = || owned(input.name.as_deref());
    let address = || owned(input.address.as_deref());
    let optional = |value: Option<&str>| value.map(|found| owned(Some(found))).transpose();
    Ok(Some(match (input.op.as_str(), input.remove) {
        ("static_host", true) => DnsChange::RemoveStaticHost {
            domain: name()?,
            address: address()?,
        },
        ("fqdn_group", true) => match (input.address.is_some(), input.enabled) {
            (true, Some(false)) => DnsChange::RemoveFqdnExclude {
                name: name()?,
                address: address()?,
            },
            (true, _) => DnsChange::RemoveFqdnInclude {
                name: name()?,
                address: address()?,
            },
            (false, None) if input.description.is_none() && input.value.is_none() => {
                DnsChange::RemoveFqdnGroup { name: name()? }
            }
            (false, _) => return Err(McpFailure::InvalidArguments),
        },
        ("route", false) => {
            let mut route = DnsRoute::new(text(input.name.as_deref())?);
            route.gateway = optional(input.address.as_deref())?;
            route.interface = optional(input.interface.as_deref())?;
            route.auto = input.auto;
            route.reject = input.reject;
            DnsChange::Route(route)
        }
        ("route", true) => DnsChange::RemoveRoute {
            group: name()?,
            interface: owned(input.interface.as_deref())?,
        },
        ("filter_profile", true)
            if input.client.is_none()
                && input.interface.is_none()
                && input.preset.is_none()
                && input.profile.is_none() =>
        {
            DnsChange::RemoveFilterProfile { name: name()? }
        }
        ("filter_profile", true) if input.client.is_none() && input.preset.is_some() => {
            DnsChange::RemoveAssignInterfacePreset {
                interface: owned(input.interface.as_deref())?,
                preset: optional(input.preset.as_deref())?,
            }
        }
        ("filter_profile", true) if input.client.is_none() && input.profile.is_some() => {
            DnsChange::RemoveAssignInterfaceProfile {
                interface: owned(input.interface.as_deref())?,
                profile: optional(input.profile.as_deref())?,
            }
        }
        _ => return Ok(None),
    }))
}
