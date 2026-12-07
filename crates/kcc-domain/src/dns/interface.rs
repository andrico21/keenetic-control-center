//! The interface a content filter is assigned to, spelled as the router's row spells it.

use super::DnsChange;
use crate::{Result, RouterCtx, interfaces::listed};

/// The id of the row of the router's interface list that `typed` names, by its id or its key.
///
/// # Errors
///
/// Returns [`crate::DomainError::ItemAbsent`] when the router lists no such interface, and
/// the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
async fn id(router: &RouterCtx, typed: &str) -> Result<String> {
    Ok(listed::read(router)
        .await?
        .row(typed)?
        .id
        .as_str()
        .to_owned())
}

/// `change` with the interface of a content-filter assignment named by the router's row id.
///
/// The line the plan sends then names the interface as the router does whichever way the
/// caller spelled it; any other change is returned as it is.
///
/// # Errors
///
/// As [`id`].
// NOT cancel-safe: see [`id`].
pub(super) async fn spelled(router: &RouterCtx, change: &DnsChange) -> Result<DnsChange> {
    if let DnsChange::AssignInterfaceProfile { interface, profile } = change {
        Ok(DnsChange::AssignInterfaceProfile {
            interface: id(router, interface).await?,
            profile: profile.clone(),
        })
    } else if let DnsChange::AssignInterfacePreset { interface, preset } = change {
        Ok(DnsChange::AssignInterfacePreset {
            interface: id(router, interface).await?,
            preset: preset.clone(),
        })
    } else {
        Ok(change.clone())
    }
}
