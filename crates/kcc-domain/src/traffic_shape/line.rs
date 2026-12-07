//! The CLI lines of the speed limits and the read-back each one is verified by.

use kcc_app::workflow::{CliChangeRequest, VerificationSpec};
use kcc_catalog::ValidatedRequest;
use kcc_rci::ObjectName;
use serde_json::{Value, json};

use crate::{ChangeOp, DomainError, Result, request_words::text, verification};

/// The path of the per-client limit in the catalog.
pub(super) const HOST: &str = "ip traffic-shape host";

/// The path of the limit of every unregistered client in the catalog.
pub(super) const UNKNOWN_HOST: &str = "ip traffic-shape unknown-host";

/// The path of a segment's limit in the catalog.
pub(super) const INTERFACE: &str = "interface traffic-shape";

/// Whether `request` removes the limit (`"no": true`).
fn removes(request: &ValidatedRequest) -> bool {
    request.value().get("no") == Some(&Value::Bool(true))
}

/// `rate <n> [asymmetric <n>] [schedule <name>]` of a limit request.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the request has no rate.
fn tail(request: &ValidatedRequest) -> Result<String> {
    let value = request.value();
    let rate = value
        .get("rate")
        .and_then(Value::as_u64)
        .ok_or(DomainError::InvalidResponse)?;
    let mut words = format!("rate {rate}");
    if let Some(upstream) = value.get("upstream-rate").and_then(Value::as_u64) {
        words = format!("{words} asymmetric {upstream}");
    }
    if let Some(schedule) = value.get("schedule").and_then(Value::as_str) {
        words = format!("{words} schedule {schedule}");
    }
    Ok(words)
}

/// The CLI line of one validated speed-limit request; `interface` names the segment of a
/// segment limit, which its body does not carry.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] for a request this module does not render, or
/// one that lacks a member its line needs.
pub(super) fn render(request: &ValidatedRequest, interface: Option<&ObjectName>) -> Result<String> {
    match (request.path.as_str(), interface) {
        (HOST, _) if removes(request) => Ok(format!("no {HOST} {}", text(request, "mac")?)),
        (HOST, _) => Ok(format!(
            "{HOST} {} {}",
            text(request, "mac")?,
            tail(request)?
        )),
        (UNKNOWN_HOST, _) if removes(request) => Ok(format!("no {UNKNOWN_HOST} rate")),
        (UNKNOWN_HOST, _) => Ok(format!("{UNKNOWN_HOST} {}", tail(request)?)),
        (INTERFACE, Some(name)) if removes(request) => {
            Ok(format!("no interface {name} traffic-shape"))
        }
        (INTERFACE, Some(name)) => Ok(format!("interface {name} traffic-shape {}", tail(request)?)),
        _ => Err(DomainError::InvalidResponse),
    }
}

/// The `show rc ip traffic-shape host` row of the client a request names.
///
/// Its MAC address and rate after a set, no row of its MAC address after a removal. No other
/// client's row satisfies either.
///
/// A removal is read from the `ip` node down to the list, because the router may leave the
/// `traffic-shape` node, or the list, out with the last row; a read that starts at the list
/// would take that for a row that is still there.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the request lacks its MAC address or rate.
fn host_row(request: &ValidatedRequest) -> Result<Option<VerificationSpec>> {
    if request.path != HOST {
        return Ok(None);
    }
    let mac = text(request, "mac")?;
    let resource = |nodes: &[&str]| -> Vec<String> {
        ["show", "rc"]
            .iter()
            .chain(nodes)
            .map(|word| (*word).to_owned())
            .collect()
    };
    Ok(Some(if removes(request) {
        VerificationSpec::lacking(
            resource(&["ip"]),
            "/traffic-shape/host".to_owned(),
            json!({"mac": mac}),
        )
        .keyed(vec!["mac".to_owned()])
    } else {
        let rate = request
            .value()
            .get("rate")
            .cloned()
            .ok_or(DomainError::InvalidResponse)?;
        VerificationSpec::holding(
            resource(&["ip", "traffic-shape", "host"]),
            String::new(),
            json!({"mac": mac, "rate": rate}),
        )
    }))
}

/// The protected request of a speed-limit plan.
///
/// The planned lines are each verified in the running configuration, with the expectations the
/// plan added beside them (the complete line, the rows of the family that stay) and the row of
/// a client's limit read back by MAC address.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when a request lacks a member its read-back
/// needs, and [`DomainError::Workflow`] when a line cannot be given a read-back of its own.
pub(super) fn request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    let mut request = verification::complete(CliChangeRequest::new(
        operation.commands.clone(),
        Vec::new(),
        operation.permission,
        json!({"operation": "traffic-shape"}),
    ))?;
    request.verify.extend(operation.verify.clone());
    for validated in &operation.requests {
        request.verify.extend(host_row(validated)?);
    }
    Ok(request)
}
