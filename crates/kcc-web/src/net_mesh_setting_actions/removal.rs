//! The removal of an automatic-update value of the mesh settings.

use kcc_domain::{DomainError, RouterCtx, components};

use crate::page_kit::{change::Change, submit::Planned};

/// A removal of an automatic-update value, once the router is read to keep it.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router keeps no such value.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn removed(
    domain: &RouterCtx,
    planned: kcc_domain::ChangeOp,
) -> Result<Planned, DomainError> {
    components::auto_update::require_listed(domain, &planned).await?;
    let request = components::change_request(&planned)?;
    Ok(Planned::of(&[planned], Change::Cli(request)))
}
