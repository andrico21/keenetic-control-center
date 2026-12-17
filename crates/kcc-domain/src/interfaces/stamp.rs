//! The stamp of an interface: a digest of what the running configuration holds of it, taken to
//! tell whether anybody changed it between two moments.

use core::{
    hash::{Hash as _, Hasher as _},
    str::from_utf8,
};
use std::hash::DefaultHasher;

use kcc_rci::ConfigKind;
use secrecy::ExposeSecret as _;

use crate::{DomainError, Result, RouterCtx};

/// What the running configuration holds of one interface, apart from whether it is up or down:
/// every setting, a credential as stored.
///
/// Two stamps of the same interface are equal when nobody changed any of it between them. A
/// stamp is a digest of the interface's lines: no value is kept, and the text is hashed in
/// place, in the wiped buffer the router's answer arrived in.
#[derive(Eq, PartialEq)]
pub(crate) struct Stamp(Option<u64>);

/// Takes the stamp of the interface `id`: none when the configuration has no such interface.
///
/// # Errors
///
/// Returns an error when the router request fails or the configuration is not text
/// ([`crate::DomainError::Rci`], [`crate::DomainError::InvalidResponse`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, one read request; cancellation changes nothing on the router.
pub(crate) async fn take(router: &RouterCtx, id: &str) -> Result<Stamp> {
    let bytes = router.client.download_config(ConfigKind::Running).await?;
    let text = from_utf8(bytes.expose_secret()).map_err(|_error| DomainError::InvalidResponse)?;
    let header = format!("interface {id}");
    let mut lines = text.lines().skip_while(|line| line.trim_end() != header);
    if lines.next().is_none() {
        return Ok(Stamp(None));
    }
    let mut digest = DefaultHasher::new();
    for line in lines.take_while(|line| line.starts_with(' ')) {
        let setting = line.trim();
        if !matches!(setting, "up" | "down") {
            setting.hash(&mut digest);
        }
    }
    Ok(Stamp(Some(digest.finish())))
}
