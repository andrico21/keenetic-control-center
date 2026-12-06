//! The read of every speed limit the router keeps.

use serde_json::json;

use super::model::Shapes;
use crate::{Result, RouterCtx, rc_nodes};

/// Reads the per-client limits and the limit of every unregistered client (`show rc ip
/// traffic-shape`) and the limit of each segment (`show rc interface`).
///
/// # Errors
///
/// Returns [`crate::DomainError::Rci`] when the read fails and
/// [`crate::DomainError::UnreadableAnswer`] when an answer does not decode.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read-only batch; cancellation changes nothing on the router.
pub(super) async fn shapes(router: &RouterCtx) -> Result<Shapes> {
    let nodes = rc_nodes::read(
        router,
        &[
            ("ip", json!({"traffic-shape": {}})),
            ("interface", json!({})),
        ],
    )
    .await?;
    let [ip, interfaces] = nodes.as_slice() else {
        return Err(crate::DomainError::InvalidResponse);
    };
    Shapes::decode(router.client.log_id(), ip.as_ref(), interfaces.as_ref())
}
