//! Planners for the speed limits: set, change and remove, each refused before anything is
//! sent when it names a row the router does not keep.

use kcc_app::{permissions::Permission, workflow::CliCommand};
use kcc_catalog::Risk;
use kcc_rci::{Mac, ObjectName};
use serde_json::{Map, Value, json};

use super::{
    line::{self, HOST, INTERFACE, UNKNOWN_HOST},
    model::{InterfaceLimit, Limit, SegmentLimit, Shape, invalid},
    read,
};
use crate::{
    ChangeOp, Result, RouterCtx,
    interfaces::{ManagementVerdict, listed},
    planning,
    planning::validate,
};

/// The catalog body of `shape`: its rate, upload rate and schedule.
fn body(shape: &Shape) -> Map<String, Value> {
    let mut members = Map::new();
    drop(members.insert("rate".to_owned(), json!(shape.rate.kilobits_per_second())));
    if let Some(upstream) = shape.upstream {
        drop(members.insert(
            "upstream-rate".to_owned(),
            json!(upstream.kilobits_per_second()),
        ));
    }
    if let Some(schedule) = &shape.schedule {
        drop(members.insert("schedule".to_owned(), json!(schedule.as_str())));
    }
    members
}

/// One validated request `path` with `members`, rendered as one CLI line.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] when the catalog refuses the request.
fn planned(
    router: &RouterCtx,
    path: &str,
    members: &Value,
    interface: Option<&ObjectName>,
    risk: Risk,
) -> Result<ChangeOp> {
    let validated = validate(router, path, members)?;
    let command = CliCommand::new(line::render(&validated, interface)?, validated)?;
    let mut operation = ChangeOp::new(Vec::new(), Vec::new(), risk, Permission::Write, false);
    operation.push(command);
    Ok(operation)
}

/// The limit of the client `mac`.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] for an address no client has (a broadcast, a
/// multicast or an all-zero address) and when the catalog refuses the request.
pub(super) fn host(router: &RouterCtx, mac: Mac, shape: &Shape) -> Result<ChangeOp> {
    let octets = mac.octets();
    if octets.first().is_some_and(|first| first & 1 == 1) || octets == [0; 6] {
        return Err(invalid("mac"));
    }
    let mut members = body(shape);
    drop(members.insert("mac".to_owned(), json!(mac.to_string())));
    planned(router, HOST, &Value::Object(members), None, Risk::Write)
}

/// The limit of every unregistered client; it has no schedule.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] for a schedule, which that limit has none of, and
/// when the catalog refuses the request.
pub(super) fn unregistered(router: &RouterCtx, shape: &Shape) -> Result<ChangeOp> {
    if shape.schedule.is_some() {
        return Err(invalid("schedule"));
    }
    planned(
        router,
        UNKNOWN_HOST,
        &Value::Object(body(shape)),
        None,
        Risk::Write,
    )
}

/// The limit of a segment, at the risk of `verdict` for its interface.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router does not list the interface
/// under exactly that name, [`crate::DomainError::Validation`] when the catalog refuses the
/// request, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn interface(
    router: &RouterCtx,
    limit: &SegmentLimit,
    verdict: ManagementVerdict,
) -> Result<ChangeOp> {
    listed::require(router, &[limit.interface.as_str()]).await?;
    planned(
        router,
        INTERFACE,
        &Value::Object(body(&limit.shape)),
        Some(&limit.interface),
        verdict.risk(),
    )
}

/// Removes the limit of the client `mac`, named by the MAC address as the router lists it.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no limit of `mac`,
/// [`crate::DomainError::ItemAmbiguous`] when it lists more than one, and the read's and
/// the catalog's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn remove_host(router: &RouterCtx, mac: Mac) -> Result<ChangeOp> {
    let wanted = mac.to_string();
    let shapes = read::shapes(router).await?;
    let held = planning::only(shapes.hosts.iter().filter_map(|row| {
        row.mac
            .as_deref()
            .filter(|found| found.eq_ignore_ascii_case(&wanted))
    }))?;
    planned(
        router,
        HOST,
        &json!({"mac": held, "no": true}),
        None,
        Risk::Write,
    )
}

/// Removes the limit of every unregistered client.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router keeps no such limit, and the
/// read's and the catalog's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn remove_unregistered(router: &RouterCtx) -> Result<ChangeOp> {
    let shapes = read::shapes(router).await?;
    let _held: &Limit = planning::only(shapes.unregistered.iter())?;
    planned(
        router,
        UNKNOWN_HOST,
        &json!({"no": true}),
        None,
        Risk::Write,
    )
}

/// Removes the limit of the segment `interface`, at the risk of `verdict`.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router keeps no limit for the
/// interface, [`crate::DomainError::ItemAmbiguous`] when it lists it twice, and the read's
/// and the catalog's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn remove_interface(
    router: &RouterCtx,
    interface: &ObjectName,
    verdict: ManagementVerdict,
) -> Result<ChangeOp> {
    let shapes = read::shapes(router).await?;
    let _held: &InterfaceLimit = planning::only(
        shapes
            .interfaces
            .iter()
            .filter(|row| row.name == interface.as_str()),
    )?;
    planned(
        router,
        INTERFACE,
        &json!({"no": true}),
        Some(interface),
        verdict.risk(),
    )
}
