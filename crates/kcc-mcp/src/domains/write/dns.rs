//! `kcc_dns_write`.

use kcc_domain::dns::{
    self, DnsChange, FilterEngine, HttpsUpstream, RebindProtection, TlsUpstream,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::Value;

use super::common::{apply_cli, check_op, needed, open, text};
use crate::{KccMcp, McpFailure, domains::table::Area, support::route::parse};

mod entries;

/// DNS write operations.
pub(super) const DNS_OPS: &[&str] = &[
    "tls_upstream",
    "https_upstream",
    "filter_engine",
    "filter_profile",
    "intercept",
    "rebind_protect",
    "max_ttl",
    "route",
    "name_server",
    "static_host",
    "fqdn_group",
    "nextdns_assign",
];

/// Arguments of `kcc_dns_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent flags of the tool's JSON arguments"
)]
#[serde(deny_unknown_fields)]
pub(super) struct DnsInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a management change.
    #[serde(default)]
    confirm: bool,
    /// Profile, group, or domain name; the TLS server name for `tls_upstream`; the
    /// server's domain for `name_server` with `remove` (empty for an empty one); the
    /// domain list of `route`.
    #[serde(default)]
    name: Option<String>,
    /// Upstream URL, filter engine, or rebind mode (`auto`, `strict` or `off`).
    #[serde(default)]
    value: Option<String>,
    /// Address for `name_server`, `tls_upstream`, `static_host`, and `fqdn_group`; the
    /// gateway of `route`.
    #[serde(default)]
    address: Option<String>,
    /// Description for `filter_profile` and `fqdn_group`.
    #[serde(default)]
    description: Option<String>,
    /// Client host for profile or `NextDNS` assignment.
    #[serde(default)]
    client: Option<String>,
    /// Interface for profile assignment, upstream binding, or `NextDNS`.
    #[serde(default)]
    interface: Option<String>,
    /// Filter preset for an assignment.
    #[serde(default)]
    preset: Option<String>,
    /// Filter profile for an assignment.
    #[serde(default)]
    profile: Option<String>,
    /// Flag for `intercept`; for `fqdn_group` with `address`, excludes instead of includes.
    #[serde(default)]
    enabled: Option<bool>,
    /// Maximum TTL (absent clears it), `NextDNS` token, or the `tls_upstream` port.
    #[serde(default)]
    number: Option<u32>,
    /// Removes the entry instead of adding it (`filter_profile` with `client` and the
    /// `preset` or `profile` the router lists for it, `name_server`, `tls_upstream`,
    /// `https_upstream`, `static_host`, `route`; `fqdn_group` removes the group, which then
    /// takes no `enabled`, `description` or `value`, or with `address` the included domain,
    /// or the excluded one with `enabled: false`; `filter_profile` removes the content filter
    /// of `interface`, the profile one when `profile` is given and the preset one when `preset`
    /// is, which must be the one assigned), named as `running_configuration` lists it.
    #[serde(default)]
    remove: bool,
    /// Adds the `auto` keyword to a `route`.
    #[serde(default)]
    auto: bool,
    /// Adds the `reject` keyword to a `route`.
    #[serde(default)]
    reject: bool,
}

/// An owned bounded text argument.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn owned(value: Option<&str>) -> Result<String, McpFailure> {
    text(value).map(str::to_owned)
}

/// Assigns a preset or profile to a client host or interface.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn assignment(input: &DnsInput) -> Result<DnsChange, McpFailure> {
    let preset = input
        .preset
        .as_deref()
        .map(|value| owned(Some(value)))
        .transpose()?;
    Ok(match (input.client.as_deref(), preset) {
        (Some(host), Some(named)) => DnsChange::AssignHostPreset {
            host: owned(Some(host))?,
            preset: named,
        },
        (Some(host), None) => DnsChange::AssignHostProfile {
            host: owned(Some(host))?,
            profile: owned(input.profile.as_deref())?,
        },
        (None, Some(named)) => DnsChange::AssignInterfacePreset {
            interface: owned(input.interface.as_deref())?,
            preset: named,
        },
        (None, None) => DnsChange::AssignInterfaceProfile {
            interface: owned(input.interface.as_deref())?,
            profile: owned(input.profile.as_deref())?,
        },
    })
}

/// The DNS server change of `input` (added, or removed with `remove`), or `None` for an
/// operation that is not about a server.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn server(input: &DnsInput) -> Result<Option<DnsChange>, McpFailure> {
    let address = || owned(input.address.as_deref());
    let port = input
        .number
        .map(u16::try_from)
        .transpose()
        .map_err(|_error| McpFailure::InvalidArguments)?;
    let optional = |value: Option<&str>| value.map(|found| owned(Some(found))).transpose();
    Ok(Some(match (input.op.as_str(), input.remove) {
        ("https_upstream", false) => {
            let mut upstream = HttpsUpstream::new(text(input.value.as_deref())?);
            upstream.interface.clone_from(&input.interface);
            DnsChange::HttpsUpstream(upstream)
        }
        ("https_upstream", true) => DnsChange::RemoveHttpsUpstream {
            url: owned(input.value.as_deref())?,
        },
        ("tls_upstream", false) => {
            let mut upstream = TlsUpstream::new(&address()?);
            upstream.port = port;
            upstream.server_name = optional(input.name.as_deref())?;
            upstream.interface = optional(input.interface.as_deref())?;
            DnsChange::TlsUpstream(upstream)
        }
        ("tls_upstream", true) => DnsChange::RemoveTlsUpstream {
            address: address()?,
            port,
        },
        ("name_server", false) => DnsChange::NameServer {
            address: address()?,
        },
        ("name_server", true) => DnsChange::RemoveNameServer {
            address: address()?,
            domain: match input.name.as_deref() {
                Some("") => Some(String::new()),
                other => optional(other)?,
            },
            interface: optional(input.interface.as_deref())?,
        },
        ("filter_profile", true) => {
            let host = owned(input.client.as_deref())?;
            match input.preset.as_deref() {
                Some(named) => DnsChange::RemoveAssignHostPreset {
                    host,
                    preset: owned(Some(named))?,
                },
                None => DnsChange::RemoveAssignHostProfile {
                    host,
                    profile: owned(input.profile.as_deref())?,
                },
            }
        }
        (_, true) => return Err(McpFailure::InvalidArguments),
        (_, false) => return Ok(None),
    }))
}

/// Builds the curated DNS change of `input`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn change(input: &DnsInput) -> Result<DnsChange, McpFailure> {
    if let Some(found) = entries::entry(input)? {
        return Ok(found);
    }
    if let Some(found) = server(input)? {
        return Ok(found);
    }
    let name = || owned(input.name.as_deref());
    let address = || owned(input.address.as_deref());
    Ok(match input.op.as_str() {
        "filter_engine" => DnsChange::FilterEngine(match text(input.value.as_deref())? {
            "interceptor" => FilterEngine::Interceptor,
            "nextdns" => FilterEngine::NextDns,
            "opkg" => FilterEngine::Opkg,
            "public" => FilterEngine::Public,
            "skydns" => FilterEngine::SkyDns,
            _ => return Err(McpFailure::InvalidArguments),
        }),
        "filter_profile" if input.preset.is_some() || input.profile.is_some() => assignment(input)?,
        "filter_profile" => match input.description.as_deref() {
            Some(description) => DnsChange::FilterProfileDescription {
                name: name()?,
                description: owned(Some(description))?,
            },
            None => DnsChange::FilterProfile { name: name()? },
        },
        "intercept" => DnsChange::Intercept {
            enabled: needed(input.enabled)?,
        },
        "rebind_protect" => DnsChange::RebindProtect(match text(input.value.as_deref())? {
            "auto" => RebindProtection::Auto,
            "strict" => RebindProtection::Strict,
            "off" => RebindProtection::Off,
            _ => return Err(McpFailure::InvalidArguments),
        }),
        "max_ttl" => DnsChange::MaxTtl(input.number),
        "static_host" => DnsChange::StaticHost {
            domain: name()?,
            address: address()?,
        },
        "fqdn_group" => match (input.address.as_deref(), input.description.as_deref()) {
            (Some(_), _) if input.enabled == Some(false) => DnsChange::FqdnExclude {
                name: name()?,
                address: address()?,
            },
            (Some(_), _) => DnsChange::FqdnInclude {
                name: name()?,
                address: address()?,
            },
            (None, Some(description)) => DnsChange::FqdnDescription {
                name: name()?,
                description: owned(Some(description))?,
            },
            (None, None) => DnsChange::FqdnGroup { name: name()? },
        },
        _ => {
            let token = needed(input.number)?;
            match input.client.as_deref() {
                Some(host) => DnsChange::NextDnsHost {
                    host: owned(Some(host))?,
                    token,
                },
                None => DnsChange::NextDnsInterface {
                    interface: owned(input.interface.as_deref())?,
                    token,
                },
            }
        }
    })
}

/// Runs one DNS write.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply_cli`; dropped mid-way, the change may
// be applied before its read-back or timer cleanup.
pub(super) async fn dns(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: DnsInput = parse(arguments)?;
    check_op(DNS_OPS, &input.op)?;
    let opened = open(
        server,
        Area::Dns,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    let change = change(&input)?;
    let planned = match dns::require_listed(&opened.2, &change).await {
        Ok(spelled) => dns::plan_change(&opened.2, &spelled),
        Err(error) => Err(error),
    };
    apply_cli(
        server,
        &opened,
        (planned, input.confirm, dns::change_request),
    )
    .await
}
