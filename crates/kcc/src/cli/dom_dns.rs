//! DNS proxy commands: the reads, and the writes through the typed `DnsChange` planner.

use kcc_app::permissions::Permission;
use kcc_domain::dns::{
    self, DnsChange, DnsRoute, FilterEngine, HttpsUpstream, RebindProtection, TlsUpstream,
};

use super::{
    args_dom_dns::{DnsCommand, EngineChoice, RebindChoice},
    context::Ctx,
    domains::Session,
    exit::Outcome,
};

/// What a `dns` command asks for.
enum Request {
    /// The DNS proxy state.
    Proxy,
    /// The configured resolvers, records and lists.
    Config,
    /// A typed configuration change.
    Change(DnsChange),
}

/// Runs a `dns` command.
///
/// # Errors
///
/// Returns the command's failure with its exit code.
// NOT cancel-safe: changes may apply before cancellation.
pub(crate) async fn dns(ctx: &Ctx, command: DnsCommand) -> Outcome {
    let change = match request(command) {
        Request::Proxy => {
            let session = Session::open(ctx, Permission::Read).await?;
            return session.show(&dns::read_dns_proxy(session.router()).await?);
        }
        Request::Config => {
            let session = Session::open(ctx, Permission::Read).await?;
            return session.show(&dns::read_configuration(session.router()).await?);
        }
        Request::Change(change) => change,
    };
    let session = Session::open(ctx, Permission::Write).await?;
    let operation = dns::listed::plan(session.router(), &change).await?;
    session
        .cli(&operation, dns::change_request(&operation)?)
        .await
}

/// What `command` asks for: a read, or the typed DNS change.
fn request(command: DnsCommand) -> Request {
    let change = match command {
        DnsCommand::Proxy => return Request::Proxy,
        DnsCommand::Config => return Request::Config,
        DnsCommand::TlsUpstream {
            address,
            port,
            server_name,
            spki_hash,
            interface,
            domain,
        } => DnsChange::TlsUpstream(tls(
            (address, port),
            (server_name, spki_hash),
            (interface, domain),
        )),
        DnsCommand::HttpsUpstream {
            url,
            format,
            hash,
            interface,
            domain,
        } => DnsChange::HttpsUpstream(https(&url, (format, hash), (interface, domain))),
        DnsCommand::FilterEngine { engine } => DnsChange::FilterEngine(match engine {
            EngineChoice::Interceptor => FilterEngine::Interceptor,
            EngineChoice::Nextdns => FilterEngine::NextDns,
            EngineChoice::Opkg => FilterEngine::Opkg,
            EngineChoice::Public => FilterEngine::Public,
            EngineChoice::Skydns => FilterEngine::SkyDns,
        }),
        DnsCommand::FilterProfile { name, description } => match description {
            Some(text) => DnsChange::FilterProfileDescription {
                name,
                description: text,
            },
            None => DnsChange::FilterProfile { name },
        },
        DnsCommand::FilterAssign {
            host,
            interface,
            preset,
            profile,
            remove,
        } => assignment((host, interface), (preset, profile), remove),
        DnsCommand::Intercept { state } => DnsChange::Intercept {
            enabled: state.enabled(),
        },
        DnsCommand::RebindProtect { mode } => DnsChange::RebindProtect(rebind(mode)),
        DnsCommand::MaxTtl { seconds } => DnsChange::MaxTtl(seconds),
        DnsCommand::Route {
            group,
            gateway,
            interface,
            auto,
            reject,
        } => route(&group, (gateway, interface), (auto, reject)),
        DnsCommand::RemoveRoute { group, interface } => DnsChange::RemoveRoute { group, interface },
        DnsCommand::RemoveStaticHost { domain, address } => {
            DnsChange::RemoveStaticHost { domain, address }
        }
        DnsCommand::RemoveFqdnGroup {
            name,
            include,
            exclude,
        } => fqdn_removal(name, (include, exclude)),
        DnsCommand::NameServer { address } => DnsChange::NameServer { address },
        DnsCommand::RemoveFilterProfile { name } => DnsChange::RemoveFilterProfile { name },
        DnsCommand::RemoveNameServer {
            address,
            domain,
            interface,
        } => DnsChange::RemoveNameServer {
            address,
            domain,
            interface,
        },
        DnsCommand::RemoveTlsUpstream { address, port } => {
            DnsChange::RemoveTlsUpstream { address, port }
        }
        DnsCommand::RemoveHttpsUpstream { url } => DnsChange::RemoveHttpsUpstream { url },
        DnsCommand::StaticHost { domain, address } => DnsChange::StaticHost { domain, address },
        DnsCommand::FqdnGroup {
            name,
            description,
            include,
            exclude,
        } => fqdn(name, (description, include, exclude)),
        DnsCommand::Nextdns {
            token,
            host,
            interface,
        } => host.map_or_else(
            || DnsChange::NextDnsInterface {
                interface: interface.unwrap_or_default(),
                token,
            },
            |mac| DnsChange::NextDnsHost { host: mac, token },
        ),
    };
    Request::Change(change)
}

/// The domain's rebind protection mode of the command line's choice.
const fn rebind(mode: RebindChoice) -> RebindProtection {
    match mode {
        RebindChoice::Auto => RebindProtection::Auto,
        RebindChoice::Strict => RebindProtection::Strict,
        RebindChoice::Off => RebindProtection::Off,
    }
}

/// The route of the domain list `group` through `gateway` and `interface`, with the `auto`
/// and `reject` keywords it carries.
fn route(
    group: &str,
    (gateway, interface): (Option<String>, Option<String>),
    (auto, reject): (bool, bool),
) -> DnsChange {
    let mut route = DnsRoute::new(group);
    route.gateway = gateway;
    route.interface = interface;
    route.auto = auto;
    route.reject = reject;
    DnsChange::Route(route)
}

/// The removal of the domain list `name`, or of its `include` or `exclude` domain.
fn fqdn_removal(name: String, (include, exclude): (Option<String>, Option<String>)) -> DnsChange {
    match (include, exclude) {
        (Some(address), _) => DnsChange::RemoveFqdnInclude { name, address },
        (None, Some(address)) => DnsChange::RemoveFqdnExclude { name, address },
        (None, None) => DnsChange::RemoveFqdnGroup { name },
    }
}

/// The DNS-over-TLS upstream at `address` and `port`, with its server name, SPKI hash,
/// interface and DNS suffix.
fn tls(
    (address, port): (String, Option<u16>),
    (server_name, spki_hash): (Option<String>, Option<String>),
    (interface, domain): (Option<String>, Option<String>),
) -> TlsUpstream {
    let mut upstream = TlsUpstream::new(&address);
    upstream.port = port;
    upstream.server_name = server_name;
    upstream.spki_hash = spki_hash;
    upstream.interface = interface;
    upstream.domain = domain;
    upstream
}

/// The DNS-over-HTTPS upstream at `url`, with its format, hash, interface and DNS suffix.
fn https(
    url: &str,
    (format, hash): (Option<String>, Option<String>),
    (interface, domain): (Option<String>, Option<String>),
) -> HttpsUpstream {
    let mut upstream = HttpsUpstream::new(url);
    upstream.format = format;
    upstream.hash = hash;
    upstream.interface = interface;
    upstream.domain = domain;
    upstream
}

/// A filtering assignment of `(preset, profile)` to `(host, interface)`, or with `remove` the
/// removal of the one the router lists for it; clap requires exactly one of each pair.
fn assignment(
    (host, interface): (Option<String>, Option<String>),
    (preset, profile): (Option<String>, Option<String>),
    remove: bool,
) -> DnsChange {
    if remove {
        return removal((host, interface), (preset, profile));
    }
    match (host, preset) {
        (Some(mac), Some(name)) => DnsChange::AssignHostPreset {
            host: mac,
            preset: name,
        },
        (Some(mac), None) => DnsChange::AssignHostProfile {
            host: mac,
            profile: profile.unwrap_or_default(),
        },
        (None, Some(name)) => DnsChange::AssignInterfacePreset {
            interface: interface.unwrap_or_default(),
            preset: name,
        },
        (None, None) => DnsChange::AssignInterfaceProfile {
            interface: interface.unwrap_or_default(),
            profile: profile.unwrap_or_default(),
        },
    }
}

/// The removal of the preset or profile the router lists for `(host, interface)`; clap
/// requires exactly one of each pair.
fn removal(
    (host, interface): (Option<String>, Option<String>),
    (preset, profile): (Option<String>, Option<String>),
) -> DnsChange {
    match (host, preset) {
        (Some(mac), Some(name)) => DnsChange::RemoveAssignHostPreset {
            host: mac,
            preset: name,
        },
        (Some(mac), None) => DnsChange::RemoveAssignHostProfile {
            host: mac,
            profile: profile.unwrap_or_default(),
        },
        (None, assigned @ Some(_)) => DnsChange::RemoveAssignInterfacePreset {
            interface: interface.unwrap_or_default(),
            preset: assigned,
        },
        (None, None) => DnsChange::RemoveAssignInterfaceProfile {
            interface: interface.unwrap_or_default(),
            profile,
        },
    }
}

/// An FQDN object-group change; clap allows at most one of the three options.
fn fqdn(
    name: String,
    (description, include, exclude): (Option<String>, Option<String>, Option<String>),
) -> DnsChange {
    match (description, include, exclude) {
        (Some(text), _, _) => DnsChange::FqdnDescription {
            name,
            description: text,
        },
        (None, Some(address), _) => DnsChange::FqdnInclude { name, address },
        (None, None, Some(address)) => DnsChange::FqdnExclude { name, address },
        (None, None, None) => DnsChange::FqdnGroup { name },
    }
}
