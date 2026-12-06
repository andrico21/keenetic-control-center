//! The speed limits of the clients and of the segments: set, change and remove.

use kcc_domain::{
    ChangeOp, interfaces,
    traffic_shape::{
        self,
        model::{SegmentLimit, Shape, SpeedLimit},
    },
};
use serde_json::Value;

use super::common::{Opened, applied, apply, mac, needed, object};
use crate::{
    KccMcp, McpFailure,
    support::errors::{map_domain, map_workflow},
};

/// Whose limit a call sets or removes.
pub(super) enum Whose<'call> {
    /// One client, by MAC address.
    Client(Option<&'call str>),
    /// Every unregistered client.
    Unregistered,
    /// One segment, by its interface.
    Segment(Option<&'call str>),
}

/// The arguments of a speed-limit call.
pub(super) struct Limit<'call> {
    /// Whose limit.
    pub whose: Whose<'call>,
    /// The rate in kilobits per second.
    pub rate: Option<u32>,
    /// The upload rate of an asymmetric limit.
    pub upstream: Option<u32>,
    /// The schedule the limit holds in.
    pub schedule: Option<&'call str>,
    /// Whether the call removes the limit.
    pub remove: bool,
    /// Whether the caller confirmed a management change.
    pub confirm: bool,
}

/// The limit the call names, each rate refused when out of range.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
fn shape(limit: &Limit<'_>) -> Result<Shape, McpFailure> {
    let mut shape = Shape::new(SpeedLimit::new(needed(limit.rate)?).map_err(map_domain)?);
    if let Some(upstream) = limit.upstream {
        shape = shape.with_upstream(SpeedLimit::new(upstream).map_err(map_domain)?);
    }
    if let Some(schedule) = limit.schedule {
        shape = shape.with_schedule(object(Some(schedule))?);
    }
    Ok(shape)
}

/// Plans the call's limit; a segment's is planned at the risk of its interface.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it only plans from read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
async fn plan(opened: &Opened, limit: &Limit<'_>) -> Result<ChangeOp, McpFailure> {
    let ctx = &opened.2;
    let planned = match (&limit.whose, limit.remove) {
        (Whose::Client(found), true) => traffic_shape::plan_remove_client(ctx, mac(*found)?).await,
        (Whose::Client(found), false) => {
            traffic_shape::plan_client(ctx, mac(*found)?, &shape(limit)?)
        }
        (Whose::Unregistered, true) => traffic_shape::plan_remove_unregistered(ctx).await,
        (Whose::Unregistered, false) => traffic_shape::plan_unregistered(ctx, &shape(limit)?),
        (Whose::Segment(found), remove) => {
            let name = object(*found)?;
            let verdict = interfaces::detect_management(ctx, &name)
                .await
                .map_err(map_domain)?;
            if remove {
                traffic_shape::plan_remove_segment(ctx, &name, verdict).await
            } else {
                traffic_shape::plan_segment(ctx, &SegmentLimit::new(name, shape(limit)?), verdict)
                    .await
            }
        }
    };
    planned.map_err(map_domain)
}

/// Sets or removes the call's limit through the change workflow.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: it sends the planned change through `apply`; dropped mid-way, the change may be
// applied without its read-back, audit receipt or timer cleanup.
pub(super) async fn run(
    server: &KccMcp,
    opened: &Opened,
    limit: &Limit<'_>,
) -> Result<Value, McpFailure> {
    let operation = plan(opened, limit).await?;
    let result = apply(
        server,
        opened,
        (&operation, limit.confirm, async |changes| {
            traffic_shape::apply(changes, &operation)
                .await
                .map_err(map_workflow)
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}
