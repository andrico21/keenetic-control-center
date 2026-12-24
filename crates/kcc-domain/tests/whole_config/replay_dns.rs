//! (B) Every DNS change variant, replayed on the name servers, upstreams, domain lists
//! and routes of the configuration and on one synthetic item of each kind.

use kcc_domain::{
    DomainId,
    dns::{self, DnsChange, DnsRoute, FilterEngine, HttpsUpstream, RebindProtection, TlsUpstream},
};
use serde_json::Value;

use crate::{
    capture::TestResult,
    replay_ops::{Outcomes, Replayed, keys, rows, send, text},
    support::Fixture,
};

/// One change of every DNS variant on synthetic values: the additions, then the removals, then
/// a route with a gateway and both flags.
fn synthetic() -> Vec<DnsChange> {
    let mut changes = additions();
    changes.extend(removals());
    changes.push(DnsChange::Route(full_route("group-31", "Bridge0")));
    changes
}

/// One change of every DNS variant that sets something, on synthetic values.
fn additions() -> Vec<DnsChange> {
    let named = |name: &str| name.to_owned();
    vec![
        DnsChange::TlsUpstream(TlsUpstream::new("192.0.2.31")),
        DnsChange::HttpsUpstream(HttpsUpstream::new(
            "https://doh-31.example.invalid/dns-query",
        )),
        DnsChange::FilterEngine(FilterEngine::Public),
        DnsChange::FilterProfile {
            name: named("profile-31"),
        },
        DnsChange::FilterProfileDescription {
            name: named("profile-31"),
            description: named("text-31"),
        },
        DnsChange::AssignHostPreset {
            host: named("02:00:00:00:31:31"),
            preset: named("preset-31"),
        },
        DnsChange::AssignHostProfile {
            host: named("02:00:00:00:31:31"),
            profile: named("profile-31"),
        },
        DnsChange::AssignInterfacePreset {
            interface: named("Bridge0"),
            preset: named("preset-31"),
        },
        DnsChange::AssignInterfaceProfile {
            interface: named("Bridge0"),
            profile: named("profile-31"),
        },
        DnsChange::Intercept { enabled: false },
        DnsChange::RebindProtect(RebindProtection::Auto),
        DnsChange::MaxTtl(Some(3_600)),
        DnsChange::Route(DnsRoute::new("group-31")),
        DnsChange::NameServer {
            address: named("192.0.2.53"),
        },
        DnsChange::StaticHost {
            domain: named("host-31.example.invalid"),
            address: named("192.0.2.31"),
        },
        DnsChange::FqdnGroup {
            name: named("group-31"),
        },
        DnsChange::FqdnDescription {
            name: named("group-31"),
            description: named("text-31"),
        },
        DnsChange::FqdnInclude {
            name: named("group-31"),
            address: named("host-31.example.invalid"),
        },
        DnsChange::FqdnExclude {
            name: named("group-31"),
            address: named("host-32.example.invalid"),
        },
        DnsChange::NextDnsHost {
            host: named("02:00:00:00:31:31"),
            token: 31,
        },
        DnsChange::NextDnsInterface {
            interface: named("Bridge0"),
            token: 31,
        },
    ]
}

/// One change of every DNS variant that takes something away, on synthetic values.
fn removals() -> Vec<DnsChange> {
    let named = |name: &str| name.to_owned();
    vec![
        DnsChange::RemoveHttpsUpstream {
            url: named("https://doh-31.example.invalid/dns-query"),
        },
        DnsChange::RemoveAssignHostPreset {
            host: named("02:00:00:00:31:31"),
            preset: named("preset-31"),
        },
        DnsChange::RemoveAssignHostProfile {
            host: named("02:00:00:00:31:31"),
            profile: named("profile-31"),
        },
        DnsChange::RemoveTlsUpstream {
            address: named("192.0.2.31"),
            port: None,
        },
        DnsChange::RemoveStaticHost {
            domain: named("host-31.example.invalid"),
            address: named("192.0.2.31"),
        },
        DnsChange::RemoveFqdnGroup {
            name: named("group-31"),
        },
        DnsChange::RemoveFilterProfile {
            name: named("profile-31"),
        },
        DnsChange::RemoveFqdnInclude {
            name: named("group-31"),
            address: named("host-31.example.invalid"),
        },
        DnsChange::RemoveFqdnExclude {
            name: named("group-31"),
            address: named("host-32.example.invalid"),
        },
        DnsChange::RemoveRoute {
            group: named("group-31"),
            interface: named("Bridge0"),
        },
        DnsChange::RemoveAssignInterfaceProfile {
            interface: named("Bridge0"),
            profile: None,
        },
        DnsChange::RemoveAssignInterfacePreset {
            interface: named("Bridge0"),
            preset: None,
        },
    ]
}

/// A route of the domain list `group` through `interface`, with a gateway and both flags.
fn full_route(group: &str, interface: &str) -> DnsRoute {
    let mut route = DnsRoute::new(group);
    route.gateway = Some("192.0.2.1".to_owned());
    route.interface = Some(interface.to_owned());
    route.auto = true;
    route.reject = true;
    route
}

/// The changes on the items the configuration holds: each name server, upstream, domain
/// list and route is removed or re-added.
fn configured(rc: &Value) -> Vec<DnsChange> {
    let mut planned = Vec::new();
    for row in rows(rc, "/ip/name-server") {
        if let Some(address) = text(row, "address") {
            planned.push(DnsChange::NameServer {
                address: address.clone(),
            });
            planned.push(DnsChange::RemoveNameServer {
                address,
                domain: text(row, "domain"),
                interface: text(row, "interface"),
            });
        }
    }
    for row in rows(rc, "/dns-proxy/tls/upstream") {
        if let Some(address) = text(row, "address") {
            let port = row
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|number| u16::try_from(number).ok());
            planned.push(DnsChange::RemoveTlsUpstream { address, port });
        }
    }
    for row in rows(rc, "/dns-proxy/https/upstream") {
        if let Some(url) = text(row, "url") {
            planned.push(DnsChange::RemoveHttpsUpstream { url });
        }
    }
    for (kind, profile) in [("preset", false), ("profile", true)] {
        for row in rows(rc, &format!("/dns-proxy/filter/assign/host/{kind}")) {
            if let (Some(host), Some(name)) = (text(row, "host"), text(row, kind)) {
                planned.push(if profile {
                    DnsChange::RemoveAssignHostProfile {
                        host,
                        profile: name,
                    }
                } else {
                    DnsChange::RemoveAssignHostPreset { host, preset: name }
                });
            }
        }
    }
    for row in rows(rc, "/ip/host") {
        if let (Some(domain), Some(address)) = (text(row, "domain"), text(row, "address")) {
            planned.push(DnsChange::StaticHost {
                domain: domain.clone(),
                address: address.clone(),
            });
            planned.push(DnsChange::RemoveStaticHost { domain, address });
        }
    }
    let lists = rc.pointer("/object-group/fqdn");
    for name in keys(rc, "/object-group/fqdn") {
        planned.push(DnsChange::FqdnDescription {
            name: name.clone(),
            description: "text-31".to_owned(),
        });
        planned.push(DnsChange::FqdnInclude {
            name: name.clone(),
            address: "host-31.example.invalid".to_owned(),
        });
        planned.push(DnsChange::FqdnExclude {
            name: name.clone(),
            address: "host-32.example.invalid".to_owned(),
        });
        let node = lists.and_then(|all| all.get(&name)).unwrap_or(&Value::Null);
        for row in rows(node, "/include") {
            if let Some(address) = text(row, "address") {
                planned.push(DnsChange::RemoveFqdnInclude {
                    name: name.clone(),
                    address,
                });
            }
        }
        for row in rows(node, "/exclude") {
            if let Some(address) = text(row, "address") {
                planned.push(DnsChange::RemoveFqdnExclude {
                    name: name.clone(),
                    address,
                });
            }
        }
        planned.push(DnsChange::RemoveFqdnGroup { name });
    }
    for row in rows(rc, "/dns-proxy/route") {
        if let Some(group) = text(row, "group") {
            planned.push(DnsChange::Route(DnsRoute::new(&group)));
            if let Some(interface) = text(row, "interface") {
                planned.push(DnsChange::Route(full_route(&group, &interface)));
                planned.push(DnsChange::RemoveRoute { group, interface });
            }
        }
    }
    planned
}

/// Every DNS change, planned and sent through the protected workflow.
pub(crate) async fn replay(fixture: &Fixture, rc: &Value, out: &mut Outcomes) -> TestResult {
    for change in synthetic().into_iter().chain(configured(rc)) {
        let planned = dns::plan_change(fixture.context(), &change)
            .and_then(|plan| dns::change_request(&plan));
        let outcome = send(fixture, planned).await?;
        out.push(Replayed::of_change(DomainId::Dns, &change, outcome));
    }
    Ok(())
}
