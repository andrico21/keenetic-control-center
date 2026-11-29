//! Source-address evidence for bridge classification: the router's ARP table and the
//! connected hosts of `show ip hotspot`.

use core::{fmt::Display, net::IpAddr};

use kcc_rci::{RciBody, RciPath, decode_value};
use serde::Deserialize;
use serde_json::Value;

use super::ObservedSource;
use crate::{RouterCtx, clients, lenient};

/// ARP row as `show ip arp` lists it.
#[derive(Deserialize)]
struct ArpRow {
    /// ARP address.
    address: Option<IpAddr>,
    /// The address under its other spelling; a row may carry both.
    ip: Option<IpAddr>,
    /// Carrying interface.
    interface: Option<String>,
}

/// The fields of a `show ip hotspot` row that evidence needs; every other field is
/// ignored, so a field the evidence does not use cannot drop the list.
#[derive(Deserialize)]
struct HostRow {
    /// Address, under the ARP spelling.
    address: Option<IpAddr>,
    /// Address.
    ip: Option<IpAddr>,
    /// Carrying interface: an id, or the router's `interface` object; offline hosts
    /// have none.
    #[serde(default, deserialize_with = "clients::hotspot::interface_id")]
    interface: Option<String>,
}

/// Evidence from one row: its address and carrying interface, when it has both.
fn source(
    address: Option<IpAddr>,
    ip: Option<IpAddr>,
    interface: Option<String>,
) -> Option<ObservedSource> {
    Some(ObservedSource {
        address: address.or(ip)?,
        interface: interface?,
    })
}

/// Reads ARP and hotspot source-address evidence best-effort; a read or an answer that
/// gives none is logged at DEBUG with its value-free cause.
// NOT cancel-safe: it only sends `show` reads, but it may sign in first, and a sign-in dropped
// mid-way can leave an orphaned router session.
pub(super) async fn sources(router: &RouterCtx) -> Vec<ObservedSource> {
    let mut found = Vec::new();
    if let Some(answer) = answer(router, ["show", "ip", "arp"], "show ip arp").await {
        match decode_value::<Vec<ArpRow>>("show ip arp", &answer) {
            Ok(rows) => found.extend(
                rows.into_iter()
                    .filter_map(|row| source(row.address, row.ip, row.interface)),
            ),
            Err(detail) => unavailable(router, "show ip arp", &detail),
        }
    }
    if let Some(answer) = answer(router, ["show", "ip", "hotspot"], "show ip hotspot").await {
        let rows = lenient::unwrap_envelope(&answer, "host");
        match decode_value::<Vec<HostRow>>("show ip hotspot", &rows) {
            Ok(hosts) => found.extend(
                hosts
                    .into_iter()
                    .filter_map(|host| source(host.address, host.ip, host.interface)),
            ),
            Err(detail) => unavailable(router, "show ip hotspot", &detail),
        }
    }
    found
}

/// The JSON answer of one topology read, or `None` after logging why there is none.
// NOT cancel-safe: one `show` read, which may sign in first.
async fn answer(router: &RouterCtx, segments: [&str; 3], resource: &str) -> Option<Value> {
    let path = RciPath::from_segments(segments).ok()?;
    match router.client.show(&path, &()).await {
        Ok(RciBody::Json(response)) => Some(response.value),
        Ok(_) => {
            unavailable(router, resource, &"the answer is not JSON");
            None
        }
        Err(error) => {
            unavailable(router, resource, &format_args!("{error:?}"));
            None
        }
    }
}

/// Logs that `resource` gave no evidence; `cause` is value-free (a decode detail, or the
/// error's Debug, which carries no router message).
fn unavailable(router: &RouterCtx, resource: &str, cause: &dyn Display) {
    tracing::debug!(
        target: "kcc_domain::interfaces::management",
        router = %router.client.log_id(),
        resource = %resource,
        cause = %cause,
        "management evidence unavailable"
    );
}
