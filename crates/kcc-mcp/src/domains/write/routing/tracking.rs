//! The tracking writes of `kcc_routing_write`: objects and their attachment to a VRRP group.

use kcc_domain::routing::tracking::{apply::apply as apply_tracking, model::VrrpTrack, plan};
use serde_json::Value;

use super::{
    super::common::{Opened, applied, apply, needed, text},
    RouteInput,
};
use crate::{KccMcp, McpFailure, support::errors::map_domain};

/// Runs one tracking write: an object's creation (`remove` false) or removal, or the
/// attachment of the object `id` to a VRRP group, or its detaching.
///
/// A creation is a write; the attachment, its removal and the removal of an attached object
/// are management changes and need `confirm`.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: transmitted work may precede verification or recovery cleanup.
pub(super) async fn run(
    server: &KccMcp,
    opened: &Opened,
    input: &RouteInput,
) -> Result<Value, McpFailure> {
    let ctx = &opened.2;
    let id = || text(input.id.as_deref());
    let interface = || text(input.interface.as_deref());
    let operation = match (input.op.as_str(), input.remove) {
        ("track_ip_routing", false) => plan::add_ip_routing(ctx, id()?, interface()?).await,
        ("track_list_boolean", false) => {
            plan::add_list_boolean(ctx, id()?, text(input.composition.as_deref())?).await
        }
        ("track_ip_routing" | "track_list_boolean", true) => plan::remove(ctx, id()?).await,
        (_, false) => {
            let row = VrrpTrack::new(
                interface()?,
                needed(input.group)?,
                id()?,
                needed(input.decrement)?,
            );
            plan::attach(ctx, &row).await
        }
        (_, true) => plan::detach(ctx, interface()?, needed(input.group)?, id()?).await,
    }
    .map_err(map_domain)?;
    let result = apply(
        server,
        opened,
        (&operation, input.confirm, async |changes| {
            apply_tracking(changes, ctx, &operation)
                .await
                .map_err(map_domain)
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}
