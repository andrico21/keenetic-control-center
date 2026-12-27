//! The lines and read-backs of the DNS changes beyond the servers.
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
//! A custom filter profile is read back twice, on its addition and its removal: by its line
//! in the running configuration, and by its name in the router's profile list
//! (`show rc dns-proxy filter profile`), which can keep a profile that has no line. That
//! exact node is asked, not a parent of it, because the router's own web page asks it so.
//!
//! What a change needs the router to list first is in [`super::listed`].

use alloc::{format, vec};

use kcc_app::workflow::{PresencePredicate, VerificationSpec};
use serde_json::{Map, Value, json};

use super::{DnsChange, DnsRoute, readback, rebind};
use crate::{Result, cli_token, pointer, verification::config_spec};

/// The line of a change written inside its context or with keywords the catalog body does
/// not carry; `None` for a change the catalog renderer writes.
///
/// # Errors
///
/// Returns [`crate::DomainError::InvalidCliToken`] when a name, domain or interface is not one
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
    if let DnsChange::FilterProfile { name } = change {
        return profile(name, true);
    }
    if let DnsChange::RemoveFilterProfile { name } = change {
        return profile(name, false);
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

/// The read-backs of the custom filter profile `name`, added (`present`) or removed: its
/// line, with every line under it, and its name in the router's profile list.
fn profile(name: &str, present: bool) -> Vec<VerificationSpec> {
    let line = config_spec(
        ["dns-proxy", "filter", "profile", name]
            .into_iter()
            .map(|word| json!(word))
            .collect(),
        4,
        present,
    );
    let listed = VerificationSpec::presence(
        resource(&["dns-proxy", "filter", "profile"]),
        format!("/{}", pointer::escape(name)),
        if present {
            PresencePredicate::Present
        } else {
            PresencePredicate::Absent
        },
    );
    vec![line, listed]
}

/// `object-group fqdn <name> <kind> <address>`.
///
/// # Errors
///
/// Returns [`crate::DomainError::InvalidCliToken`] when the name or the address is not one word.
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
/// Returns [`crate::DomainError::InvalidCliToken`] when a value is not one word.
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
    VerificationSpec::lacking(
        resource(&["object-group", "fqdn"]),
        format!("/{}/{kind}", pointer::escape(name)),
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
