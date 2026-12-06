//! The interfaces a router lists, by the exact name it lists them under.

use crate::{DomainError, Result, RouterCtx, interfaces};

/// Refuses a name the router does not list as an interface in exactly that spelling.
///
/// A router may resolve an interface name in another letter case, so a name that is only a
/// case variant of a listed one is not accepted: the line that names it would reach the
/// listed interface under a verdict computed for another name.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when a name is not listed, and the read's errors
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request; cancellation changes nothing on the router.
pub(crate) async fn require(router: &RouterCtx, names: &[&str]) -> Result<()> {
    let listed = interfaces::read_interfaces(router).await?;
    let known = |name: &str| {
        listed.contains_key(name)
            || listed
                .values()
                .any(|interface| interface.id.as_deref() == Some(name))
    };
    if names.iter().all(|name| known(name)) {
        Ok(())
    } else {
        Err(DomainError::ItemAbsent)
    }
}
