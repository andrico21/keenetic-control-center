//! The class gate of the raw read commands.

use kcc_app::audit::Attempt;
use kcc_catalog::{Risk, ValidatedRequest};

use super::{
    context::{Ctx, Services, Target},
    exit::{Outcome, denied},
};

/// Refuses a read of a request the catalog classes above a read, and audits the refusal.
///
/// A GET of a path that is not a `show` can run the command, and a read skips the change
/// workflow (the confirmation, the backup, the recovery timer, the read-back), so no class
/// and no kind is let through: a setting is read with a `show` or a typed command, and a
/// change is sent with `rci post`.
///
/// # Errors
///
/// Returns the policy refusal (exit 10) for a request classed above a read.
// NOT cancel-safe: the refusal audit may append after cancellation.
pub(super) async fn require_read(
    ctx: &Ctx,
    services: &Services,
    target: &Target,
    validated: &ValidatedRequest,
) -> Outcome {
    if validated.risk <= Risk::Read {
        return Ok(());
    }
    ctx.attempt(
        services,
        "cli.refused",
        Some(target.id()),
        Attempt::Forbidden,
    )
    .await;
    Err(denied(target.id()))
}
