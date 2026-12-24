//! The catalog path and body of each DNS change, the request the catalog validates.

use serde_json::{Value, json};

use super::{DnsChange, FilterEngine, HttpsUpstream, TlsUpstream, readback, rebind};

/// The catalog path and body of one DNS change.
#[expect(
    clippy::too_many_lines,
    reason = "one arm per DNS change, each a catalog path and its body"
)]
pub(super) fn catalog_input(change: &DnsChange) -> (&'static str, Value) {
    let (path, mut body) = match change {
        DnsChange::TlsUpstream(value) => ("dns-proxy tls upstream", tls_body(value)),
        DnsChange::HttpsUpstream(value) => ("dns-proxy https upstream", https_body(value)),
        DnsChange::FilterEngine(engine) => (
            "dns-proxy filter engine",
            json!({"engine":engine_name(*engine)}),
        ),
        DnsChange::FilterProfile { name } => ("dns-proxy filter profile", json!({"name":name})),
        DnsChange::RemoveFilterProfile { name } => {
            ("dns-proxy filter profile", json!({"no":true,"name":name}))
        }
        DnsChange::FilterProfileDescription { name, description } => (
            "dns-proxy filter profile description",
            json!({"name":name,"description":description}),
        ),
        DnsChange::AssignHostPreset { host, preset } => (
            "dns-proxy filter assign host preset",
            json!({"host":host,"preset":preset}),
        ),
        DnsChange::AssignHostProfile { host, profile } => (
            "dns-proxy filter assign host profile",
            json!({"host":host,"profile":profile}),
        ),
        DnsChange::AssignInterfacePreset { interface, preset } => (
            "dns-proxy filter assign interface preset",
            json!({"interface":interface,"preset":preset}),
        ),
        DnsChange::AssignInterfaceProfile { interface, profile } => (
            "dns-proxy filter assign interface profile",
            json!({"interface":interface,"profile":profile}),
        ),
        DnsChange::Intercept { enabled } => (
            "dns-proxy intercept enable",
            if *enabled {
                json!({})
            } else {
                json!({"no":true})
            },
        ),
        DnsChange::RebindProtect(mode) => ("dns-proxy rebind-protect", rebind::body(*mode)),
        DnsChange::MaxTtl(value) => (
            "dns-proxy max-ttl",
            value.map_or_else(|| json!({"no":true}), |ttl| json!({"max-ttl":ttl})),
        ),
        DnsChange::Route(route) => (
            "dns-proxy route object-group",
            json!({"group":route.group,"gateway":route.gateway,"interface":route.interface}),
        ),
        DnsChange::NameServer { address } => ("ip name-server", json!({"address":address})),
        DnsChange::StaticHost { domain, address } => host(domain, address, false),
        DnsChange::FqdnGroup { name } => group(name, false),
        DnsChange::FqdnDescription {
            name: _,
            description,
        } => (
            "object-group fqdn description",
            json!({"description":description}),
        ),
        DnsChange::FqdnInclude { name: _, address } => member(INCLUDE, address, false),
        DnsChange::FqdnExclude { name: _, address } => member(EXCLUDE, address, false),
        DnsChange::NextDnsHost { host, token } => {
            ("nextdns assign", json!({"host":host,"token":token}))
        }
        DnsChange::NextDnsInterface { interface, token } => {
            ("nextdns assign", json!({"iface":interface,"token":token}))
        }
        DnsChange::RemoveAssignHostPreset { host, preset: _ } => host_removal(false, host),
        DnsChange::RemoveAssignHostProfile { host, profile: _ } => host_removal(true, host),
        DnsChange::RemoveHttpsUpstream { url } => {
            ("dns-proxy https upstream", json!({"no":true,"url":url}))
        }
        DnsChange::RemoveTlsUpstream { address, port } => (
            "dns-proxy tls upstream",
            json!({"no":true,"address":address,"port":port}),
        ),
        DnsChange::RemoveNameServer {
            address,
            domain,
            interface,
        } => {
            let rendered = domain.as_deref().or_else(|| interface.as_ref().map(|_| ""));
            (
                "ip name-server",
                json!({"no":true,"address":address,"domain":rendered,"interface":interface}),
            )
        }
        DnsChange::RemoveStaticHost { domain, address } => host(domain, address, true),
        DnsChange::RemoveFqdnGroup { name } => group(name, true),
        DnsChange::RemoveFqdnInclude { name: _, address } => member(INCLUDE, address, true),
        DnsChange::RemoveFqdnExclude { name: _, address } => member(EXCLUDE, address, true),
        DnsChange::RemoveAssignInterfaceProfile {
            interface,
            profile: _,
        } => unassign(ASSIGN_PROFILE, interface),
        DnsChange::RemoveAssignInterfacePreset {
            interface,
            preset: _,
        } => unassign(ASSIGN_PRESET, interface),
        DnsChange::RemoveRoute { group, interface } => (
            "dns-proxy route object-group",
            json!({"no":true,"group":group,"interface":interface}),
        ),
    };
    if let Some(fields) = body.as_object_mut() {
        fields.retain(|_key, value| !value.is_null());
    }
    (path, body)
}

/// The catalog path of the content-filter profile of an interface.
const ASSIGN_PROFILE: &str = "dns-proxy filter assign interface profile";

/// The catalog path of the content-filter preset of an interface.
const ASSIGN_PRESET: &str = "dns-proxy filter assign interface preset";

/// The removal of the content filter of `interface` at the catalog path `path`.
fn unassign(path: &'static str, interface: &str) -> (&'static str, Value) {
    (path, json!({"no":true,"interface":interface}))
}

/// The catalog path and body of the removal of the preset (or `profile`) assigned to `host`.
fn host_removal(profile: bool, host: &str) -> (&'static str, Value) {
    let path = if profile {
        "dns-proxy filter assign host profile"
    } else {
        "dns-proxy filter assign host preset"
    };
    (path, json!({"no":true,"host":host}))
}

/// The catalog path of an included domain of a list.
const INCLUDE: &str = "object-group fqdn include";

/// The catalog path of an excluded domain of a list.
const EXCLUDE: &str = "object-group fqdn exclude";

/// `body` with the `no` keyword when `removal`.
fn negated(mut body: Value, removal: bool) -> Value {
    if removal && let Some(fields) = body.as_object_mut() {
        drop(fields.insert("no".to_owned(), Value::Bool(true)));
    }
    body
}

/// The catalog path and body of a static record, or of its removal.
fn host(domain: &str, address: &str, removal: bool) -> (&'static str, Value) {
    (
        "ip host",
        negated(json!({"domain":domain,"address":address}), removal),
    )
}

/// The catalog path and body of a domain list, or of its removal.
fn group(name: &str, removal: bool) -> (&'static str, Value) {
    ("object-group fqdn", negated(json!({"name":name}), removal))
}

/// The catalog path and body of an entry of a domain list at `path`, or of its removal.
fn member(path: &'static str, address: &str, removal: bool) -> (&'static str, Value) {
    (path, negated(json!({"address":address}), removal))
}

/// The catalog body of a DNS-over-TLS upstream.
///
/// An unset port is the router's default, named; the other unset arguments are dropped
/// with every other `null` before validation, so neither the request nor the line carries
/// them.
fn tls_body(value: &TlsUpstream) -> Value {
    json!({
        "address":value.address,
        "port":value.port.unwrap_or(readback::DEFAULT_TLS_PORT),
        "fqdn":value.server_name,
        "hash":value.spki_hash,
        "interface":value.interface,
        "domain":value.domain
    })
}

/// The catalog body of a DNS-over-HTTPS upstream; an unset format is the router's
/// default, named.
fn https_body(value: &HttpsUpstream) -> Value {
    json!({
        "url":value.url,
        "format":value.format.as_deref().unwrap_or(readback::DEFAULT_HTTPS_FORMAT),
        "hash":value.hash,
        "interface":value.interface,
        "domain":value.domain
    })
}

/// The router name of a DNS filter engine.
const fn engine_name(engine: FilterEngine) -> &'static str {
    match engine {
        FilterEngine::Interceptor => "interceptor",
        FilterEngine::NextDns => "nextdns",
        FilterEngine::Opkg => "opkg",
        FilterEngine::Public => "public",
        FilterEngine::SkyDns => "skydns",
    }
}
