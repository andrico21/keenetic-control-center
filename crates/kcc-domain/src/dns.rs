//! DNS proxy, resolver, static-record, and domain-list operations.

mod body;
mod builders;
mod change;
pub mod configured;
mod entries;
/// The filters assigned to clients.
pub mod host_filters;
mod interface;
pub mod listed;
mod operations;
pub mod profiles;
mod readback;
mod rebind;
mod render;

use alloc::collections::BTreeMap;

use kcc_app::workflow::CliChangeRequest;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{ChangeOp, DomainDescriptor, DomainId, Result, RouterCtx, read_show};

/// Tolerant encrypted-upstream collection.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct UpstreamCollection {
    /// Upstream argument rows as returned by the router.
    pub upstream: Vec<Vec<String>>,
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Tolerant `show dns-proxy` model.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub struct DnsProxyState {
    /// DNS-over-TLS upstreams.
    pub tls: Option<UpstreamCollection>,
    /// DNS-over-HTTPS upstreams.
    pub https: Option<UpstreamCollection>,
    /// Configured filtering engine.
    pub filter: Option<Value>,
    /// Whether DNS interception is enabled.
    pub intercept: Option<Value>,
    /// Rebinding protection state.
    #[serde(rename = "rebind-protect")]
    pub rebind_protect: Option<Value>,
    /// Maximum answer TTL.
    #[serde(rename = "max-ttl")]
    pub max_ttl: Option<u32>,
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Tolerant running DNS configuration tree.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub struct DnsConfiguration {
    /// DNS proxy configuration.
    #[serde(rename = "dns-proxy")]
    pub dns_proxy: Option<Value>,
    /// IP resolver and static-host configuration.
    pub ip: Option<Value>,
    /// FQDN object groups.
    #[serde(rename = "object-group")]
    pub object_group: Option<Value>,
    /// `NextDNS` configuration.
    pub nextdns: Option<Value>,
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Filtering engine selected by `dns-proxy`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum FilterEngine {
    /// Built-in interception engine.
    Interceptor,
    /// `NextDNS` engine.
    NextDns,
    /// Package-provided engine.
    Opkg,
    /// Public resolver engine.
    Public,
    /// `SkyDNS` engine.
    SkyDns,
}

/// DNS rebinding protection mode: the router's `auto` and `strict` keywords of
/// `dns-proxy rebind-protect`, or the protection switched off with `no`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RebindProtection {
    /// Block the addresses of the private segments (the router's default).
    Auto,
    /// Block the addresses of the IANA special-purpose registry.
    Strict,
    /// Switch the protection off (`no dns-proxy rebind-protect`).
    Off,
}

/// DNS-over-TLS upstream settings.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct TlsUpstream {
    /// Resolver IP address.
    pub address: String,
    /// Optional resolver port.
    pub port: Option<u16>,
    /// Optional TLS server name.
    pub server_name: Option<String>,
    /// Optional SPKI hash.
    pub spki_hash: Option<String>,
    /// Optional source interface.
    pub interface: Option<String>,
    /// Optional DNS suffix routed to this resolver.
    pub domain: Option<String>,
}

/// DNS-over-HTTPS upstream settings.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct HttpsUpstream {
    /// Resolver URL.
    pub url: String,
    /// Optional response format (`dnsm` or `json`).
    pub format: Option<String>,
    /// Optional SNI/SPKI hash.
    pub hash: Option<String>,
    /// Optional source interface.
    pub interface: Option<String>,
    /// Optional DNS suffix routed to this resolver.
    pub domain: Option<String>,
}

/// DNS-based route settings.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub struct DnsRoute {
    /// FQDN object-group name.
    pub group: String,
    /// Gateway keyword when configured.
    pub gateway: Option<String>,
    /// Egress interface.
    pub interface: Option<String>,
    /// Whether the route carries the catalog's `auto` keyword.
    pub auto: bool,
    /// Whether the route carries the catalog's `reject` keyword.
    pub reject: bool,
}

/// One typed DNS configuration mutation.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub enum DnsChange {
    /// Add a DNS-over-TLS upstream.
    TlsUpstream(TlsUpstream),
    /// Add a DNS-over-HTTPS upstream.
    HttpsUpstream(HttpsUpstream),
    /// Select a filtering engine.
    FilterEngine(FilterEngine),
    /// Create a filtering profile.
    FilterProfile {
        /// Profile name.
        name: String,
    },
    /// Set a filtering profile description.
    FilterProfileDescription {
        /// Profile name.
        name: String,
        /// Profile description.
        description: String,
    },
    /// Assign a preset to a host MAC address.
    AssignHostPreset {
        /// Host MAC address.
        host: String,
        /// Preset name.
        preset: String,
    },
    /// Assign a profile to a host MAC address.
    AssignHostProfile {
        /// Host MAC address.
        host: String,
        /// Profile name.
        profile: String,
    },
    /// Assign a preset to an interface.
    AssignInterfacePreset {
        /// Interface name.
        interface: String,
        /// Preset name.
        preset: String,
    },
    /// Assign a profile to an interface.
    AssignInterfaceProfile {
        /// Interface name.
        interface: String,
        /// Profile name.
        profile: String,
    },
    /// Enable or disable global DNS interception.
    Intercept {
        /// Desired enabled state.
        enabled: bool,
    },
    /// Set DNS rebinding protection.
    RebindProtect(RebindProtection),
    /// Set or clear the maximum answer TTL.
    MaxTtl(Option<u32>),
    /// Add a DNS-based route.
    Route(DnsRoute),
    /// Add a plain DNS name server.
    NameServer {
        /// Resolver address.
        address: String,
    },
    /// Add a static DNS record.
    StaticHost {
        /// Domain name.
        domain: String,
        /// Resolved address.
        address: String,
    },
    /// Create an FQDN object group.
    FqdnGroup {
        /// Group name.
        name: String,
    },
    /// Set an FQDN object-group description.
    FqdnDescription {
        /// Group name.
        name: String,
        /// Group description.
        description: String,
    },
    /// Include a domain pattern in an FQDN object group.
    FqdnInclude {
        /// Group name.
        name: String,
        /// Included domain pattern.
        address: String,
    },
    /// Exclude a domain pattern from an FQDN object group.
    FqdnExclude {
        /// Group name.
        name: String,
        /// Excluded domain pattern.
        address: String,
    },
    /// Assign a `NextDNS` profile token to a host.
    NextDnsHost {
        /// Host MAC address.
        host: String,
        /// `NextDNS` profile token.
        token: u32,
    },
    /// Assign a `NextDNS` profile token to an interface.
    NextDnsInterface {
        /// Interface name.
        interface: String,
        /// `NextDNS` profile token.
        token: u32,
    },
    /// Remove the preset assigned to a client (`no dns-proxy filter assign host preset`).
    RemoveAssignHostPreset {
        /// The client's MAC address.
        host: String,
        /// The preset the router lists for the client: a different one is refused.
        preset: String,
    },
    /// Remove the profile assigned to a client (`no dns-proxy filter assign host profile`).
    RemoveAssignHostProfile {
        /// The client's MAC address.
        host: String,
        /// The profile the router lists for the client: a different one is refused.
        profile: String,
    },
    /// Remove the DNS-over-HTTPS upstream with this URL (`no dns-proxy https upstream`).
    RemoveHttpsUpstream {
        /// Resolver URL, the upstream's key.
        url: String,
    },
    /// Remove the DNS-over-TLS upstream at this address (`no dns-proxy tls upstream`).
    RemoveTlsUpstream {
        /// Resolver IP address.
        address: String,
        /// Resolver port, when the router lists the upstream with one.
        port: Option<u16>,
    },
    /// Remove one plain DNS name server (`no ip name-server`), named by its address,
    /// domain and interface as the router lists it.
    RemoveNameServer {
        /// Resolver address.
        address: String,
        /// DNS suffix of the server; an empty one is the router's `""`.
        domain: Option<String>,
        /// Interface the server is bound to.
        interface: Option<String>,
    },
    /// Remove one static DNS record (`no ip host`), named by its domain and address.
    RemoveStaticHost {
        /// Domain name.
        domain: String,
        /// Resolved address.
        address: String,
    },
    /// Remove one custom filtering profile (`no dns-proxy filter profile`); refused while a
    /// client or an interface is assigned it.
    RemoveFilterProfile {
        /// Profile name.
        name: String,
    },
    /// Remove an FQDN object group with its entries (`no object-group fqdn`).
    RemoveFqdnGroup {
        /// Group name.
        name: String,
    },
    /// Remove one included domain pattern from an FQDN object group.
    RemoveFqdnInclude {
        /// Group name.
        name: String,
        /// Included domain pattern.
        address: String,
    },
    /// Remove one excluded domain pattern from an FQDN object group.
    RemoveFqdnExclude {
        /// Group name.
        name: String,
        /// Excluded domain pattern.
        address: String,
    },
    /// Remove the content-filter profile assigned to an interface
    /// (`no dns-proxy filter assign interface profile <interface>`).
    RemoveAssignInterfaceProfile {
        /// Interface name, the assignment's key.
        interface: String,
        /// The profile the caller believes is assigned: another one is refused, none removes
        /// whichever is assigned.
        profile: Option<String>,
    },
    /// Remove the content-filter preset assigned to an interface
    /// (`no dns-proxy filter assign interface preset <interface>`).
    RemoveAssignInterfacePreset {
        /// Interface name, the assignment's key.
        interface: String,
        /// The preset the caller believes is assigned: another one is refused, none removes
        /// whichever is assigned.
        preset: Option<String>,
    },
    /// Remove the route of an FQDN object group through an interface
    /// (`no dns-proxy route object-group <group> <interface>`).
    RemoveRoute {
        /// FQDN object-group name.
        group: String,
        /// Egress interface, as the router lists the route.
        interface: String,
    },
}

/// DNS domain metadata.
pub const DESCRIPTOR: DomainDescriptor = DomainDescriptor {
    id: DomainId::Dns,
    read_ops: operations::READS,
    write_ops: operations::WRITES,
    required_components: &[],
};

/// Reads `show dns-proxy`.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read_dns_proxy(router: &RouterCtx) -> Result<DnsProxyState> {
    read_show(&router.client, &["show", "dns-proxy"]).await
}

/// Reads the DNS-related running configuration.
///
/// Each root (`dns-proxy`, `ip`, `object-group`, `nextdns`) is asked in its own item of one
/// batch, so a root the running configuration lacks (the router answers "not found") is
/// absent instead of failing the read.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`crate::DomainError::Rci`], [`crate::DomainError::InvalidResponse`]), or when a reply or a plan
/// does not have the expected shape ([`crate::DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
#[inline]
pub async fn read_configuration(router: &RouterCtx) -> Result<DnsConfiguration> {
    operations::read_configuration(router).await
}

/// Plans one catalog-validated DNS mutation.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`crate::DomainError::Validation`]).
#[inline]
pub fn plan_change(router: &RouterCtx, change: &DnsChange) -> Result<ChangeOp> {
    change::plan(router, change)
}

/// Refuses a removal of a DNS entry the router does not list, and an addition of one it
/// already lists, before anything is sent, and returns the change to plan.
///
/// A removal needs the row it names: an HTTPS upstream by URL, a TLS upstream by address and
/// port, a plain server by its exact address, domain and interface, a static record by domain
/// and address, a domain list by name, a list entry by list, kind and domain, a route by list
/// and interface, a content filter of an interface by the interface, the kind and, when the
/// removal names it, the profile or preset, and a client's filter by the client, the kind and the
/// name. A domain list, or a route of a list through an interface, is added only when the router
/// does not list it yet, and a content filter is assigned only to an interface the router lists,
/// by its id or its row key, and the change returned names that id. Any other change passes
/// without a read; the change returned names a client as the router lists it.
///
/// # Errors
///
/// Returns [`crate::DomainError::DnsServerAbsent`] when the router lists no such server,
/// [`crate::DomainError::DnsEntryAbsent`] when it lists no such record, list, entry, route or
/// content filter, [`crate::DomainError::DnsEntryExists`] when it already lists the list or
/// route, [`crate::DomainError::ItemAbsent`] for an interface it does not list, and the
/// read's errors ([`crate::DomainError::Rci`], [`crate::DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
pub async fn require_listed(router: &RouterCtx, change: &DnsChange) -> Result<DnsChange> {
    readback::listed(router, change).await?;
    let spelled = listed::listed(router, change).await?;
    interface::spelled(router, &spelled).await
}

/// Converts a DNS plan into the only supported protected execution request.
///
/// # Errors
///
/// Returns [`crate::DomainError::InvalidCliToken`] when a request field is not one safe CLI word,
/// [`crate::DomainError::InvalidResponse`] when a request is not a DNS command, lacks a field, or a
/// command cannot be given a read-back of its own (a secret-bearing command, or a line that is not
/// exactly one configuration row), and [`crate::DomainError::Workflow`] when a rendered line does not
/// match its request.
#[inline]
pub fn change_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    change::request(operation)
}
