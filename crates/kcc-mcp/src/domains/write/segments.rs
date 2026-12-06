//! `kcc_segments_write`: segment creation and deletion, the multicast, PPPoE and IPv6 options
//! and the speed limit of a segment.

mod options;

use kcc_domain::segments::{self, SegmentError, SegmentSpec};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use self::options::{change_options, options_of};
use super::{
    common::{Opened, apply, check_op, check_remove, ipv4, needed, noting_queued, open},
    speed,
};
use crate::{
    KccMcp, McpFailure,
    domains::table::Area,
    support::{
        errors::{map_domain, map_workflow},
        route::parse,
    },
};

/// Segment write operations.
pub(super) const SEGMENT_OPS: &[&str] = &[
    "create",
    "delete",
    "mdns",
    "igmp_proxy",
    "igmp_role",
    "pppoe_pass",
    "ipv6_subnet",
    "speed_limit",
];

/// The operations whose `remove` member removes what they add.
const REMOVING: &[&str] = &["pppoe_pass", "ipv6_subnet", "speed_limit"];

/// Arguments of `kcc_segments_write`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct SegmentInput {
    /// Router profile id.
    host: String,
    /// Write operation.
    op: String,
    /// Confirms a management change.
    #[serde(default)]
    confirm: bool,
    /// Segment id for `create` and `delete`.
    #[serde(default)]
    id: Option<u16>,
    /// VLAN id for `create`.
    #[serde(default)]
    vlan_id: Option<u16>,
    /// Segment IPv4 address for `create`.
    #[serde(default)]
    address: Option<String>,
    /// Segment IPv4 mask for `create`.
    #[serde(default)]
    mask: Option<String>,
    /// First DHCP address for `create`.
    #[serde(default)]
    dhcp_begin: Option<String>,
    /// Last DHCP address for `create`.
    #[serde(default)]
    dhcp_end: Option<String>,
    /// Switch ports joined to the segment.
    #[serde(default)]
    switch_ports: Vec<String>,
    /// Access point joined to the segment.
    #[serde(default)]
    access_point: Option<String>,
    /// The segment's interface for `igmp_role`, `speed_limit` and, as the interface the
    /// subnet is bound to, `ipv6_subnet`.
    #[serde(default)]
    interface: Option<String>,
    /// The subnet's name for `ipv6_subnet`.
    #[serde(default)]
    name: Option<String>,
    /// The interface facing the provider for `pppoe_pass`.
    #[serde(default)]
    wan: Option<String>,
    /// The segment's interface for `pppoe_pass`.
    #[serde(default)]
    lan: Option<String>,
    /// Whether the multicast DNS relay runs (`mdns`), or whether the interface has the
    /// IGMP `role` (`igmp_role`).
    #[serde(default)]
    enabled: Option<bool>,
    /// Whether the multicast DNS relay is enforced (`mdns`).
    #[serde(default)]
    enforce: Option<bool>,
    /// Whether the IGMP proxy leaves a group at once (`igmp_proxy`).
    #[serde(default)]
    fast_leave: Option<bool>,
    /// The IGMP version to pin (`igmp_proxy`): `igmp-v1`, `igmp-v2` or `auto` to clear it.
    #[serde(default)]
    version: Option<String>,
    /// The IGMP proxy role of `interface` (`igmp_role`): `upstream`, `downstream` or `fork`.
    #[serde(default)]
    role: Option<String>,
    /// How an IPv6 subnet hands out addresses (`ipv6_subnet`): `slaac` or `dhcp`.
    #[serde(default)]
    mode: Option<String>,
    /// The prefix length of an IPv6 subnet, 1 to 128.
    #[serde(default)]
    prefix_length: Option<u8>,
    /// The delegated prefix of an IPv6 subnet.
    #[serde(default)]
    delegate: Option<u16>,
    /// The number of an IPv6 subnet.
    #[serde(default)]
    number: Option<u16>,
    /// Speed limit in kilobits per second for `speed_limit`.
    #[serde(default)]
    rate: Option<u32>,
    /// Upload rate in kilobits per second of an asymmetric speed limit.
    #[serde(default)]
    upstream: Option<u32>,
    /// Schedule during which the speed limit holds.
    #[serde(default)]
    schedule: Option<String>,
    /// Removes the PPPoE pass-through, the IPv6 subnet `name` or the speed limit of
    /// `interface` instead of setting it; the router must list it.
    #[serde(default)]
    remove: bool,
}

/// Maps a multi-step segment failure.
fn map_segment(error: SegmentError) -> McpFailure {
    match error {
        SegmentError::Domain(domain) => map_domain(domain),
        SegmentError::StepFailed { step, source } => {
            tracing::warn!(step, error = ?source, "MCP segment step failed and was rolled back");
            map_workflow(*source)
        }
        SegmentError::RollbackFailed {
            step: _,
            rollback_step: _,
            source: _,
        }
        | _ => {
            tracing::error!(error = ?error, "MCP segment rollback failed");
            McpFailure::Internal
        }
    }
}

/// Runs one segment write: creation and deletion through the stepwise segment executor, the
/// options and speed limit through the change workflow.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: transmitted work may precede verification or recovery cleanup.
pub(super) async fn segments(server: &KccMcp, arguments: Value) -> Result<Value, McpFailure> {
    let input: SegmentInput = parse(arguments)?;
    check_op(SEGMENT_OPS, &input.op)?;
    check_remove(REMOVING, &input.op, input.remove)?;
    let opened = open(
        server,
        Area::Segments,
        (input.host.clone(), &input.op, input.confirm),
    )
    .await?;
    match input.op.as_str() {
        "create" | "delete" => lifecycle(server, &opened, &input).await,
        "speed_limit" => {
            let limit = speed::Limit {
                whose: speed::Whose::Segment(input.interface.as_deref()),
                rate: input.rate,
                upstream: input.upstream,
                schedule: input.schedule.as_deref(),
                remove: input.remove,
                confirm: input.confirm,
            };
            speed::run(server, &opened, &limit).await
        }
        _ => change_options(server, &opened, (&options_of(&input)?, input.confirm)).await,
    }
}

/// Creates or deletes the segment `input.id` through the stepwise segment executor.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: transmitted work may precede verification or recovery cleanup.
async fn lifecycle(
    server: &KccMcp,
    opened: &Opened,
    input: &SegmentInput,
) -> Result<Value, McpFailure> {
    let ctx = &opened.2;
    let id = needed(input.id)?;
    if input.op == "create" {
        let mut spec = SegmentSpec::new(
            id,
            needed(input.vlan_id)?,
            ipv4(input.address.as_deref())?,
            ipv4(input.mask.as_deref())?,
            ipv4(input.dhcp_begin.as_deref())?,
            ipv4(input.dhcp_end.as_deref())?,
            input.switch_ports.clone(),
        );
        if let Some(access_point) = input.access_point.clone() {
            spec = spec.with_access_point(access_point);
        }
        let operation = segments::plan_create(ctx, &spec)
            .await
            .map_err(map_domain)?;
        let queued = apply(
            server,
            opened,
            (&operation, input.confirm, async |changes| {
                drop(
                    segments::create(changes, ctx, &spec)
                        .await
                        .map_err(map_segment)?,
                );
                Ok(changes.queued_audit())
            }),
        )
        .await?;
        let reply = json!({ "applied": true, "unsaved": true, "id": id });
        return Ok(noting_queued(reply, queued));
    }
    let view = segments::read_segments(ctx)
        .await
        .map_err(map_domain)?
        .into_iter()
        .find(|segment| segment.id == id)
        .ok_or(McpFailure::InvalidArguments)?;
    let operation = view.deletion_plan(ctx).await.map_err(map_domain)?;
    let queued = apply(
        server,
        opened,
        (&operation, input.confirm, async |changes| {
            drop(
                segments::delete_discovered(changes, ctx, &view)
                    .await
                    .map_err(map_segment)?,
            );
            Ok(changes.queued_audit())
        }),
    )
    .await?;
    let reply = json!({ "applied": true, "unsaved": true, "id": id });
    Ok(noting_queued(reply, queued))
}
