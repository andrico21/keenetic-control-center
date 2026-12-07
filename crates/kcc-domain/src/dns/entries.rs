//! The lines, read-backs and preconditions of the DNS changes beyond the servers.
//!
//! They are written inside a context or keyed by more than their first word: domain list
//! entries and descriptions, routes by domain list, and the removals of static records,
//! domain lists, list entries and routes.
//!
//! Each removal is read back by the setting's own key, never by a prefix: a static record
//! by domain and address in `show rc ip host` (rows assumed `{domain, address}`), a list
//! entry by its address in the list's `include` or `exclude` rows, a route by list and
//! interface in `show rc dns-proxy` `route[]` (captured). These read-backs fail closed: a
//! row that is not an object carrying the key, or the collection in another shape, fails
//! them. A domain list's removal is read back by the running configuration's
//! `object-group fqdn <name>` line, which names its whole key. A route's addition is read
//! back by its row with the gateway, interface and flags it names.
//!
//! A removal names a row the router lists; a domain list, or a route of a list through an
//! interface, is added only when the router does not list it yet.

use alloc::{format, vec};

use kcc_app::workflow::VerificationSpec;
use serde_json::{Map, Value, json};

use super::{
    DnsChange, DnsRoute, configured,
    configured::FilterKind,
    host_filters::{HostFilterKind, host_filters},
    readback, rebind,
};
use crate::{DomainError, Result, RouterCtx, cli_token};

/// The line of a change written inside its context or with keywords the catalog body does
/// not carry; `None` for a change the catalog renderer writes.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] when a name, domain or interface is not one
/// safe CLI word, or a description not one quoted text.
pub(super) fn line(change: &DnsChange) -> Result<Option<String>> {
    Ok(Some(
        if let DnsChange::FqdnInclude { name, address } = change {
            member(name, "include", address)?
        } else if let DnsChange::FqdnExclude { name, address } = change {
            member(name, "exclude", address)?
        } else if let DnsChange::RemoveFqdnInclude { name, address } = change {
            format!("no {}", member(name, "include", address)?)
        } else if let DnsChange::RemoveFqdnExclude { name, address } = change {
            format!("no {}", member(name, "exclude", address)?)
        } else if let DnsChange::FqdnDescription { name, description } = change {
            format!(
                "object-group fqdn {} description {}",
                cli_token::token(name)?,
                cli_token::quoted_text(description)?
            )
        } else if let DnsChange::Route(route) = change {
            route_line(route)?
        } else if let DnsChange::RemoveRoute { group, interface } = change {
            format!(
                "no dns-proxy route object-group {} {}",
                cli_token::token(group)?,
                cli_token::token(interface)?
            )
        } else if let DnsChange::RebindProtect(mode) = change {
            rebind::line(*mode)
        } else {
            return Ok(None);
        },
    ))
}

/// The read-back of `change`; none for a change the running configuration check of its
/// line verifies.
pub(super) fn verify(change: &DnsChange) -> Vec<VerificationSpec> {
    if let DnsChange::RebindProtect(mode) = change {
        return rebind::verify(*mode);
    }
    let spec = if let DnsChange::HttpsUpstream(upstream) = change {
        readback::https(upstream)
    } else if let DnsChange::TlsUpstream(upstream) = change {
        readback::tls(upstream)
    } else if let DnsChange::NameServer { address } = change {
        readback::name_server(address)
    } else if let DnsChange::RemoveNameServer {
        address,
        domain,
        interface,
    } = change
    {
        readback::name_server_removed(address, domain.as_deref(), interface.as_deref())
    } else if let DnsChange::RemoveStaticHost { domain, address } = change {
        VerificationSpec::lacking(
            resource(&["ip", "host"]),
            String::new(),
            json!({"domain": domain, "address": address}),
        )
        .keyed(vec!["domain".to_owned()])
    } else if let DnsChange::RemoveFqdnInclude { name, address } = change {
        member_removed(name, "include", address)
    } else if let DnsChange::RemoveFqdnExclude { name, address } = change {
        member_removed(name, "exclude", address)
    } else if let DnsChange::RemoveAssignHostPreset { host, preset } = change {
        host_removed(host, ("preset", preset))
    } else if let DnsChange::RemoveAssignHostProfile { host, profile } = change {
        host_removed(host, ("profile", profile))
    } else if let DnsChange::Route(route) = change {
        VerificationSpec::holding(
            resource(&["dns-proxy"]),
            "/route".to_owned(),
            route_row(route),
        )
    } else if let DnsChange::RemoveRoute { group, interface } = change {
        VerificationSpec::lacking(
            resource(&["dns-proxy"]),
            "/route".to_owned(),
            json!({"group": group, "interface": interface}),
        )
        .keyed(vec!["group".to_owned()])
    } else {
        return Vec::new();
    };
    vec![spec]
}

/// What a change needs the router to list, or not to list, before it is sent.
enum Need<'change> {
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

/// Refuses a change the router's listing contradicts; any other change passes unread.
///
/// That is a removal whose row the router does not list and an addition of a domain list or
/// route it already lists. The interface of a content-filter assignment is checked where
/// it is spelled, by `interface::spelled`.
///
/// # Errors
///
/// Returns [`DomainError::DnsEntryAbsent`], [`DomainError::DnsEntryExists`], and the read's
/// error when the router cannot be read or its rows do not decode.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(super) async fn listed(router: &RouterCtx, change: &DnsChange) -> Result<()> {
    let (need, removal) = if let DnsChange::RemoveStaticHost { domain, address } = change {
        (Need::Record(domain, address), true)
    } else if let DnsChange::RemoveFqdnGroup { name } = change {
        (Need::List(name), true)
    } else if let DnsChange::FqdnGroup { name } = change {
        (Need::List(name), false)
    } else if let DnsChange::RemoveFqdnInclude { name, address } = change {
        (Need::Member(name, false, address), true)
    } else if let DnsChange::RemoveFqdnExclude { name, address } = change {
        (Need::Member(name, true, address), true)
    } else if let DnsChange::RemoveRoute { group, interface } = change {
        (Need::Route(group, Some(interface)), true)
    } else if let DnsChange::RemoveAssignHostPreset { host, preset } = change {
        (Need::HostFilter(host, false, preset), true)
    } else if let DnsChange::RemoveAssignHostProfile { host, profile } = change {
        (Need::HostFilter(host, true, profile), true)
    } else if let DnsChange::Route(route) = change {
        (Need::Route(&route.group, route.interface.as_deref()), false)
    } else if let DnsChange::RemoveAssignInterfaceProfile { interface, profile } = change {
        (
            Need::Filter(FilterKind::Profile, interface, profile.as_deref()),
            true,
        )
    } else if let DnsChange::RemoveAssignInterfacePreset { interface, preset } = change {
        (
            Need::Filter(FilterKind::Preset, interface, preset.as_deref()),
            true,
        )
    } else {
        return Ok(());
    };
    let configuration = super::read_configuration(router).await?;
    let log = router.client.log_id();
    let found = match need {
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
            host_filters(log, &configuration)?.iter().any(|row| {
                row.kind == wanted && row.name == name && row.host.eq_ignore_ascii_case(host)
            })
        }
    };
    match (removal, found) {
        (true, false) => Err(DomainError::DnsEntryAbsent),
        (false, true) => Err(DomainError::DnsEntryExists),
        (true, true) | (false, false) => Ok(()),
    }
}

/// `object-group fqdn <name> <kind> <address>`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] when the name or the address is not one word.
fn member(name: &str, kind: &str, address: &str) -> Result<String> {
    Ok(format!(
        "object-group fqdn {} {kind} {}",
        cli_token::token(name)?,
        cli_token::token(address)?
    ))
}

/// `dns-proxy route object-group <group> [<gateway>] [<interface>] [auto] [reject]`, the
/// catalog's word order.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] when a value is not one word.
fn route_line(route: &DnsRoute) -> Result<String> {
    let mut words = vec![format!(
        "dns-proxy route object-group {}",
        cli_token::token(&route.group)?
    )];
    for value in [&route.gateway, &route.interface].into_iter().flatten() {
        words.push(cli_token::token(value)?.to_owned());
    }
    for (set, keyword) in [(route.auto, "auto"), (route.reject, "reject")] {
        if set {
            words.push(keyword.to_owned());
        }
    }
    Ok(words.join(" "))
}

/// The `route[]` row a route's addition expects: its list, and its gateway and interface
/// or none; a flag it sets is `true`.
fn route_row(route: &DnsRoute) -> Value {
    let mut row = Map::new();
    drop(row.insert("group".to_owned(), json!(route.group)));
    for (member, value) in [("gateway", &route.gateway), ("interface", &route.interface)] {
        drop(row.insert(member.to_owned(), json!(value)));
    }
    for (member, set) in [("auto", route.auto), ("reject", route.reject)] {
        if set {
            drop(row.insert(member.to_owned(), json!(true)));
        }
    }
    Value::Object(row)
}

/// The read-back of a list entry's removal: no `kind` row of the list `name` holds it.
fn member_removed(name: &str, kind: &str, address: &str) -> VerificationSpec {
    let escaped = name.replace('~', "~0").replace('/', "~1");
    VerificationSpec::lacking(
        resource(&["object-group", "fqdn"]),
        format!("/{escaped}/{kind}"),
        json!({ "address": address }),
    )
    .keyed(vec!["address".to_owned()])
}

/// The read-back of a client's filter removal: no row of the kind's list names the client
/// with that filter (the router prints a MAC address in lower case).
fn host_removed(host: &str, (kind, name): (&str, &str)) -> VerificationSpec {
    VerificationSpec::lacking(
        resource(&["dns-proxy"]),
        format!("/filter/assign/host/{kind}"),
        json!({ "host": host.to_ascii_lowercase(), kind: name }),
    )
    .keyed(vec!["host".to_owned()])
}

/// The `show rc` resource of `nodes`.
pub(super) fn resource(nodes: &[&str]) -> Vec<String> {
    ["show", "rc"]
        .iter()
        .chain(nodes)
        .map(|segment| (*segment).to_owned())
        .collect()
}
