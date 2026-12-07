//! Planners for the speed limits: set, change and remove.
//!
//! Each is refused before anything is sent when it names a row the router does not keep, and
//! each is read back as the complete line with the rows beside it.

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
    ChangeOp, DomainError, Result, RouterCtx,
    beside::{Scope, beside},
    interfaces::{self, listed},
    planning,
    planning::validate,
};

/// The lines of the client and unregistered limits: `ip traffic-shape ...`.
const IP_FAMILY: &[Option<&str>] = &[Some("ip"), Some("traffic-shape")];

/// The lines of the segment limits: `interface <name> traffic-shape ...`.
const SEGMENT_FAMILY: &[Option<&str>] = &[Some("interface"), None, Some("traffic-shape")];

/// A client's limit is named by `ip traffic-shape host <mac>`.
const CLIENT: Scope<'static> = Scope {
    family: IP_FAMILY,
    identity: 4,
    complete: true,
};

/// The unregistered limit is named by `ip traffic-shape unknown-host`.
const UNREGISTERED: Scope<'static> = Scope {
    family: IP_FAMILY,
    identity: 3,
    complete: true,
};

/// A segment's limit is named by `interface <name> traffic-shape`.
const SEGMENT: Scope<'static> = Scope {
    family: SEGMENT_FAMILY,
    identity: 3,
    complete: true,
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
/// multicast or an all-zero address) and when the catalog refuses the request, and the
/// read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn host(router: &RouterCtx, mac: Mac, shape: &Shape) -> Result<ChangeOp> {
    let octets = mac.octets();
    if octets.first().is_some_and(|first| first & 1 == 1) || octets == [0; 6] {
        return Err(invalid("mac"));
    }
    let mut members = body(shape);
    drop(members.insert("mac".to_owned(), json!(mac.to_string())));
    let operation = planned(router, HOST, &Value::Object(members), None, Risk::Write)?;
    beside(router, operation, CLIENT).await
}

/// The limit of every unregistered client; it has no schedule.
///
/// Whether it covers the router's own traffic, and so kcc's own path to it, is not known, so
/// a limit is a management change: confirmed and run under the router's recovery timer, which
/// takes back a limit that locks kcc out.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] for a schedule, which that limit has none of, and
/// when the catalog refuses the request, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn unregistered(router: &RouterCtx, shape: &Shape) -> Result<ChangeOp> {
    if shape.schedule.is_some() {
        return Err(invalid("schedule"));
    }
    let operation = planned(
        router,
        UNKNOWN_HOST,
        &Value::Object(body(shape)),
        None,
        Risk::Management,
    )?;
    beside(router, operation, UNREGISTERED).await
}

/// The limit of a segment, at the management risk of its interface.
///
/// Only a bridge is a segment: a limit on a port or any other interface is refused, since
/// kcc cannot tell that it does not carry its connection. The line, the verdict and the
/// neighbour set use the id of the row the name resolves to.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router does not list the interface,
/// [`crate::DomainError::Validation`] when it is not a bridge and when the catalog refuses the
/// request, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn interface(router: &RouterCtx, limit: &SegmentLimit) -> Result<ChangeOp> {
    let row = listed::read(router).await?.row(limit.interface.as_str())?;
    if !row.is_bridge() {
        return Err(invalid("interface"));
    }
    let verdict = interfaces::detect_management(router, &row.id).await?;
    let operation = planned(
        router,
        INTERFACE,
        &Value::Object(body(&limit.shape)),
        Some(&row.id),
        verdict.risk(),
    )?;
    beside(router, operation, SEGMENT).await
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
    let operation = planned(
        router,
        HOST,
        &json!({"mac": held, "no": true}),
        None,
        Risk::Write,
    )?;
    beside(router, operation, CLIENT).await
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
    let operation = planned(
        router,
        UNKNOWN_HOST,
        &json!({"no": true}),
        None,
        Risk::Write,
    )?;
    beside(router, operation, UNREGISTERED).await
}

/// Removes the limit of the segment `interface`.
///
/// A name the router lists resolves to its row, and a bridge takes its own management risk; a
/// limit left on a port or on a name the router no longer lists is removed at management risk
/// too, since kcc cannot tell that it does not carry its connection.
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
) -> Result<ChangeOp> {
    let (name, bridge) = match listed::read(router).await?.row(interface.as_str()) {
        Ok(row) => {
            let bridge = row.is_bridge();
            (row.id, bridge)
        }
        Err(DomainError::ItemAbsent) => (interface.clone(), false),
        Err(error) => return Err(error),
    };
    let shapes = read::shapes(router).await?;
    let _held: &InterfaceLimit = planning::only(
        shapes
            .interfaces
            .iter()
            .filter(|row| row.name == name.as_str()),
    )?;
    let risk = if bridge {
        interfaces::detect_management(router, &name).await?.risk()
    } else {
        Risk::Management
    };
    let operation = planned(router, INTERFACE, &json!({"no": true}), Some(&name), risk)?;
    beside(router, operation, SEGMENT).await
}
