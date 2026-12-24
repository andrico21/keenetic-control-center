//! The names the router lists for its LEDs, controls, buttons, presses and handlers.
//!
//! The catalog reads a name case-blind and the router does not, so a name that the router
//! lists only under another letter case is refused before anything is sent.

use kcc_rci::RciError;

use super::{Indicators, maps};
use crate::{DomainError, Result, RouterCtx, system::setting::invalid};

/// The maps the router lists, or none from a router that does not answer the reads.
///
/// # Errors
///
/// As [`maps`], except that a router without the reads lists nothing.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only; cancellation changes nothing on the router.
pub(crate) async fn listed(router: &RouterCtx) -> Result<Indicators> {
    match maps(router).await {
        Err(DomainError::Rci(RciError::NotFound)) => Ok(Indicators::default()),
        answer => answer,
    }
}

/// Refuses `name` when the router lists it only under another letter case.
///
/// A variant would be sent as typed and read back under another spelling. A name the router
/// does not list at all is the catalog's to judge.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] naming `field` for a case variant of a listed name.
pub(crate) fn exact<'name>(
    listed: impl IntoIterator<Item = &'name str>,
    name: &str,
    field: &str,
) -> Result<()> {
    let mut variant = false;
    for candidate in listed {
        if candidate == name {
            return Ok(());
        }
        variant |= candidate.eq_ignore_ascii_case(name);
    }
    if variant { Err(invalid(field)) } else { Ok(()) }
}
