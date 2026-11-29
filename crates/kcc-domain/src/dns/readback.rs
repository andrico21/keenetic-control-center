//! Read-backs of DNS server changes over the rows a 5.1.10 router keeps in `show rc`.
//!
//! The router keeps each encrypted upstream in `show rc dns-proxy` as an object row whose
//! members are the catalog's argument names, and only the arguments the line gave
//! (captured: `tls.upstream[]` `{address, port, fqdn, interface}`; observed once on KN-1811
//! 5.1.10, not in the retained captures: `https.upstream[]` `{url, format}`; assumed by the
//! same rule: `hash`, `domain`). A plain server is an `ip name-server` row keyed by its
//! address, domain and interface (captured). `show dns-proxy` holds no `tls` or `https`
//! member on 5.1.10, so these read-backs never read it.
//!
//! An addition holds when a row has every argument the request names, with its value, and
//! none of the optional arguments the request leaves out: a row of the same server with
//! another server name, hash, interface or domain is another setting. The port and the
//! format are always named: an add without one sends the router's default (`853`,
//! `dnsm`), so a row of the same server with another port or format never verifies it.
//! A plain server's removal holds when every row is an object keyed by an address and
//! none is its exact row (a row in another shape fails it); the other removals are
//! verified by the generic running-configuration check of their `no` line. The row a
//! removal names is also what the removal requires the router to list before it is sent.

use alloc::vec;

use kcc_app::workflow::{VerificationSpec, WorkflowError};
use serde_json::{Map, Value, json};

use super::{DnsChange, HttpsUpstream, TlsUpstream};
use crate::{DomainError, Result, RouterCtx};

/// The DNS-over-TLS port a line without one gets: kcc names it in the line.
pub(super) const DEFAULT_TLS_PORT: u16 = 853;

/// The DNS-over-HTTPS format a line without one gets: kcc names it in the line.
pub(super) const DEFAULT_HTTPS_FORMAT: &str = "dnsm";

/// The `show rc dns-proxy` resource the upstream read-backs read whole.
fn dns_proxy() -> Vec<String> {
    vec!["show".to_owned(), "rc".to_owned(), "dns-proxy".to_owned()]
}

/// The `show rc ip name-server` resource of the plain servers.
fn name_servers() -> Vec<String> {
    vec![
        "show".to_owned(),
        "rc".to_owned(),
        "ip".to_owned(),
        "name-server".to_owned(),
    ]
}

/// The read-back of a DNS-over-HTTPS upstream: its `https.upstream` row by URL.
pub(super) fn https(upstream: &HttpsUpstream) -> VerificationSpec {
    let mut row = Map::new();
    drop(row.insert("url".to_owned(), json!(upstream.url)));
    let format = upstream.format.as_deref().unwrap_or(DEFAULT_HTTPS_FORMAT);
    drop(row.insert("format".to_owned(), json!(format)));
    named(&mut row, "hash", upstream.hash.as_deref());
    named(&mut row, "interface", upstream.interface.as_deref());
    named(&mut row, "domain", upstream.domain.as_deref());
    VerificationSpec::holding(
        dns_proxy(),
        "/https/upstream".to_owned(),
        Value::Object(row),
    )
}

/// The read-back of a DNS-over-TLS upstream: its `tls.upstream` row by address.
pub(super) fn tls(upstream: &TlsUpstream) -> VerificationSpec {
    let mut row = Map::new();
    drop(row.insert("address".to_owned(), json!(upstream.address)));
    let port = upstream.port.unwrap_or(DEFAULT_TLS_PORT);
    drop(row.insert("port".to_owned(), json!(port)));
    named(&mut row, "fqdn", upstream.server_name.as_deref());
    named(&mut row, "hash", upstream.spki_hash.as_deref());
    named(&mut row, "interface", upstream.interface.as_deref());
    named(&mut row, "domain", upstream.domain.as_deref());
    VerificationSpec::holding(dns_proxy(), "/tls/upstream".to_owned(), Value::Object(row))
}

/// The read-back of a plain server: an `ip name-server` row of the address alone.
pub(super) fn name_server(address: &str) -> VerificationSpec {
    VerificationSpec::holding(name_servers(), String::new(), plain(address, None, None))
}

/// The read-back of a plain server's removal: no `ip name-server` row is its exact row.
pub(super) fn name_server_removed(
    address: &str,
    domain: Option<&str>,
    interface: Option<&str>,
) -> VerificationSpec {
    VerificationSpec::lacking(
        name_servers(),
        String::new(),
        plain(address, domain, interface),
    )
    .keyed(vec!["address".to_owned()])
}

/// The configured row a removal names, as the expectation that the router holds it.
///
/// An HTTPS upstream by URL, a TLS upstream by address (and port when named), a plain
/// server by its exact row; `None` for a change that removes no server.
fn removed(change: &DnsChange) -> Option<VerificationSpec> {
    let (field, row) = if let DnsChange::RemoveHttpsUpstream { url } = change {
        ("/https/upstream", json!({ "url": url }))
    } else if let DnsChange::RemoveTlsUpstream { address, port } = change {
        let mut row = Map::new();
        drop(row.insert("address".to_owned(), json!(address)));
        if let Some(number) = port {
            drop(row.insert("port".to_owned(), json!(number)));
        }
        ("/tls/upstream", Value::Object(row))
    } else if let DnsChange::RemoveNameServer {
        address,
        domain,
        interface,
    } = change
    {
        let row = plain(address, domain.as_deref(), interface.as_deref());
        return Some(VerificationSpec::holding(
            name_servers(),
            String::new(),
            row,
        ));
    } else {
        return None;
    };
    Some(VerificationSpec::holding(
        dns_proxy(),
        field.to_owned(),
        row,
    ))
}

/// Refuses a removal whose row the router does not list; any other change passes unread.
///
/// # Errors
///
/// Returns [`DomainError::DnsServerAbsent`] when no configured row is the one the removal
/// names, and the read's error when the router cannot be read.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(super) async fn listed(router: &RouterCtx, change: &DnsChange) -> Result<()> {
    let Some(row) = removed(change) else {
        return Ok(());
    };
    match row.check(&router.client).await {
        Ok(()) => Ok(()),
        Err(WorkflowError::VerificationFailed { field: _ }) => Err(DomainError::DnsServerAbsent),
        Err(error) => Err(error.into()),
    }
}

/// The `ip name-server` row of `address`, `domain` and `interface`; a server on an
/// interface without a domain is the router's empty domain, `""`.
fn plain(address: &str, domain: Option<&str>, interface: Option<&str>) -> Value {
    let mut row = Map::new();
    drop(row.insert("address".to_owned(), json!(address)));
    named(&mut row, "domain", domain.or_else(|| interface.map(|_| "")));
    named(&mut row, "interface", interface);
    Value::Object(row)
}

/// Expects the member `key` of the row with `value`, or without it when `value` is unset.
fn named(row: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    drop(row.insert(
        key.to_owned(),
        value.map_or(Value::Null, |text| json!(text)),
    ));
}
