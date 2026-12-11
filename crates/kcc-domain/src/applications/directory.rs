//! The places the DLNA server serves media from: `dlna directory <directory>`.
//!
//! A directory is one line, so it is added and removed whole. The place is a [`Mount`], and a
//! directory is listed by the place the router prints: a removal names the row it found and
//! builds its line from the row's own words.

use kcc_catalog::Risk;

use super::{
    app::App,
    mount::Mount,
    plan::{at_least, require},
    state,
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token,
    ntce::line::{around, one},
    planning,
};

/// The lines of the DLNA server: `dlna ...`.
const FAMILY: &[&str] = &["dlna"];

/// A directory is named by `dlna directory <place>`.
const DIRECTORY_WORDS: usize = 3;

/// Plans adding `place` to what the DLNA server serves.
///
/// The server shows what it serves to everyone on its network, with no rights to check, so while
/// it runs the new directory is published at once: a management change, confirmed and run under
/// the router's recovery timer.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a router without the DLNA server,
/// [`DomainError::InvalidCliToken`] for a place that is not one safe word,
/// [`DomainError::ItemExists`] when the server already serves it and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, read requests only.
pub(super) async fn add(router: &RouterCtx, place: &str) -> Result<ChangeOp> {
    require(router, App::Dlna)?;
    let mount = Mount::parse(place)?;
    let held = state::configuration(router).await?;
    if held
        .dlna
        .directories
        .iter()
        .any(|known| known == mount.word())
    {
        return Err(DomainError::ItemExists);
    }
    let planned = one(router, &format!("dlna directory {}", mount.word()))?;
    let operation = if held.dlna.enabled {
        at_least(planned, Risk::Management)
    } else {
        planned
    };
    around(router, operation, FAMILY, DIRECTORY_WORDS).await
}

/// Plans removing the directory the router lists as exactly `place`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the server serves no such directory,
/// [`DomainError::InvalidCliToken`] when the router's place is not one plain word,
/// [`DomainError::Validation`] for a router without the DLNA server and the read's errors.
// NOT cancel-safe: see [`add`].
pub(super) async fn remove(router: &RouterCtx, place: &str) -> Result<ChangeOp> {
    require(router, App::Dlna)?;
    let held = state::configuration(router).await?;
    let row = planning::only(held.dlna.directories.iter().filter(|known| *known == place))?;
    let word = cli_token::token(row)?;
    let operation = one(router, &format!("no dlna directory {word}"))?;
    around(router, operation, FAMILY, DIRECTORY_WORDS).await
}
