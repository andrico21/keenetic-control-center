//! Catalog validation and protected workflow conversion for DNS changes.

use alloc::{format, vec};

use kcc_app::{
    permissions::Permission,
    workflow::{CliChangeRequest, CliCommand as ValidatedCli},
};
use kcc_catalog::Risk;
use serde_json::{Value, json};

use super::{
    DnsChange, FilterEngine, HttpsUpstream, RebindProtection, TlsUpstream, readback, render,
};
use crate::{ChangeOp, Result, RouterCtx, cli_token, planning::validate, verification};

/// Validates a typed DNS change against the selected router catalog.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`crate::DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`crate::DomainError::Validation`]).
pub(super) fn plan(router: &RouterCtx, change: &DnsChange) -> Result<ChangeOp> {
    let (path, body) = catalog_input(change);
    let validated = validate(router, path, &body)?;
    let line = if let DnsChange::FqdnInclude { name, address } = change {
        format!(
            "object-group fqdn {} include {}",
            cli_token::token(name)?,
            cli_token::token(address)?
        )
    } else if let DnsChange::FqdnExclude { name, address } = change {
        format!(
            "object-group fqdn {} exclude {}",
            cli_token::token(name)?,
            cli_token::token(address)?
        )
    } else if let DnsChange::FqdnDescription { name, description } = change {
        format!(
            "object-group fqdn {} description {}",
            cli_token::token(name)?,
            cli_token::quoted_text(description)?
        )
    } else {
        render::validated(&validated)?
    };
    let command = ValidatedCli::new(line, validated)?;
    let verify = match change {
        DnsChange::HttpsUpstream(upstream) => vec![readback::https(upstream)],
        DnsChange::TlsUpstream(upstream) => vec![readback::tls(upstream)],
        DnsChange::NameServer { address } => vec![readback::name_server(address)],
        DnsChange::FilterEngine(_)
        | DnsChange::FilterProfile { name: _ }
        | DnsChange::FilterProfileDescription {
            name: _,
            description: _,
        }
        | DnsChange::AssignHostPreset { host: _, preset: _ }
        | DnsChange::AssignHostProfile {
            host: _,
            profile: _,
        }
        | DnsChange::AssignInterfacePreset {
            interface: _,
            preset: _,
        }
        | DnsChange::AssignInterfaceProfile {
            interface: _,
            profile: _,
        }
        | DnsChange::Intercept { enabled: _ }
        | DnsChange::RebindProtect(_)
        | DnsChange::MaxTtl(_)
        | DnsChange::Route(_)
        | DnsChange::StaticHost {
            domain: _,
            address: _,
        }
        | DnsChange::FqdnGroup { name: _ }
        | DnsChange::FqdnDescription {
            name: _,
            description: _,
        }
        | DnsChange::FqdnInclude {
            name: _,
            address: _,
        }
        | DnsChange::FqdnExclude {
            name: _,
            address: _,
        }
        | DnsChange::NextDnsHost { host: _, token: _ }
        | DnsChange::NextDnsInterface {
            interface: _,
            token: _,
        }
        | DnsChange::RemoveHttpsUpstream { url: _ }
        | DnsChange::RemoveTlsUpstream {
            address: _,
            port: _,
        } => Vec::new(),
        DnsChange::RemoveNameServer {
            address,
            domain,
            interface,
        } => vec![readback::name_server_removed(
            address,
            domain.as_deref(),
            interface.as_deref(),
        )],
    };
    let mut operation = ChangeOp::new(Vec::new(), verify, Risk::Write, Permission::Write, false);
    operation.push(command);
    Ok(operation)
}

/// Converts validated DNS operations to protected CLI workflow input: the planned
/// commands, or a line rendered from each request of a plan built from requests alone.
///
/// # Errors
///
/// Returns [`crate::DomainError::InvalidCliToken`] when a field of a plan built from requests alone is
/// not one safe CLI word, [`crate::DomainError::InvalidResponse`] when such a request is not a DNS
/// command, lacks a field, or when a command cannot be given a read-back of its own (a
/// secret-bearing command, or a line that is not exactly one configuration row), and
/// [`crate::DomainError::Workflow`] when a rendered line does not match its request.
pub(super) fn request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    let commands = if operation.commands.is_empty() {
        operation
            .requests
            .iter()
            .map(|validated| {
                Ok(ValidatedCli::new(
                    render::validated(validated)?,
                    validated.clone(),
                )?)
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        operation.commands.clone()
    };
    verification::complete(CliChangeRequest::new(
        commands,
        operation.verify.clone(),
        operation.permission,
        json!({"domain":"dns"}),
    ))
}

/// The catalog path and body of one DNS change.
fn catalog_input(change: &DnsChange) -> (&'static str, Value) {
    let (path, mut body) = match change {
        DnsChange::TlsUpstream(value) => ("dns-proxy tls upstream", tls_body(value)),
        DnsChange::HttpsUpstream(value) => ("dns-proxy https upstream", https_body(value)),
        DnsChange::FilterEngine(engine) => (
            "dns-proxy filter engine",
            json!({"engine":engine_name(*engine)}),
        ),
        DnsChange::FilterProfile { name } => ("dns-proxy filter profile", json!({"name":name})),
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
        DnsChange::RebindProtect(mode) => (
            "dns-proxy rebind-protect",
            json!({"mode":rebind_name(*mode)}),
        ),
        DnsChange::MaxTtl(value) => (
            "dns-proxy max-ttl",
            value.map_or_else(|| json!({"no":true}), |ttl| json!({"max-ttl":ttl})),
        ),
        DnsChange::Route(route) => (
            "dns-proxy route object-group",
            json!({"group":route.group,"gateway":route.gateway,"interface":route.interface}),
        ),
        DnsChange::NameServer { address } => ("ip name-server", json!({"address":address})),
        DnsChange::StaticHost { domain, address } => {
            ("ip host", json!({"domain":domain,"address":address}))
        }
        DnsChange::FqdnGroup { name } => ("object-group fqdn", json!({"name":name})),
        DnsChange::FqdnDescription {
            name: _,
            description,
        } => (
            "object-group fqdn description",
            json!({"description":description}),
        ),
        DnsChange::FqdnInclude { name: _, address } => {
            ("object-group fqdn include", json!({"address":address}))
        }
        DnsChange::FqdnExclude { name: _, address } => {
            ("object-group fqdn exclude", json!({"address":address}))
        }
        DnsChange::NextDnsHost { host, token } => {
            ("nextdns assign", json!({"host":host,"token":token}))
        }
        DnsChange::NextDnsInterface { interface, token } => {
            ("nextdns assign", json!({"iface":interface,"token":token}))
        }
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
    };
    if let Some(fields) = body.as_object_mut() {
        fields.retain(|_key, value| !value.is_null());
    }
    (path, body)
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

/// The router name of a rebind protection mode.
const fn rebind_name(mode: RebindProtection) -> &'static str {
    match mode {
        RebindProtection::Auto => "auto",
        RebindProtection::Strict => "strict",
    }
}
