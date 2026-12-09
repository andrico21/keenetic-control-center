//! What the assignments of a profile decide about a change of it.
//!
//! A profile that a client or a segment is assigned acts on that assignee's traffic. It never
//! becomes a whitelist that names nothing, the state [`assign`](super::super::assign) refuses
//! to assign, and a change of it takes the management risk of every segment it is assigned
//! to, as the assignment itself did.

use kcc_catalog::Risk;

use super::{ProfileEdit, allows_nothing, is_assigned};
use crate::{
    Result, RouterCtx,
    interfaces::listed,
    ntce::{
        assign::segment_risk,
        configured::{Configuration, Profile},
        line,
    },
};

/// Refuses the change of an assigned `profile` that would leave it a whitelist naming nothing:
/// a switch to a whitelist, or the removal of its last rule.
///
/// # Errors
///
/// Returns [`crate::DomainError::Validation`] with an invalid `profile` member.
pub(super) fn keep_nameable(
    held: &Configuration,
    profile: &Profile,
    change: &ProfileEdit,
) -> Result<()> {
    if !is_assigned(held, profile) {
        return Ok(());
    }
    let rules = profile
        .applications
        .len()
        .saturating_add(profile.groups.len());
    let (kind, left) = match change {
        ProfileEdit::Kind(kind) => (Some(kind.word()), rules),
        ProfileEdit::RemoveApplication(_) | ProfileEdit::RemoveGroup(_) => {
            (profile.kind.as_deref(), rules.saturating_sub(1))
        }
        ProfileEdit::Description(_)
        | ProfileEdit::Schedule(_)
        | ProfileEdit::AddApplication(_)
        | ProfileEdit::AddGroup(_)
        | ProfileEdit::Enable => return Ok(()),
    };
    if allows_nothing(kind, left) {
        Err(line::invalid("profile"))
    } else {
        Ok(())
    }
}

/// The risk of changing `profile`: the highest management risk of the segments it is assigned
/// to, and an ordinary write when it is assigned to none.
///
/// # Errors
///
/// Returns the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn risk(
    router: &RouterCtx,
    held: &Configuration,
    profile: &Profile,
) -> Result<Risk> {
    let segments: Vec<&str> = held
        .assignments
        .interfaces
        .iter()
        .filter(|row| row.profile == profile.name)
        .map(|row| row.interface.as_str())
        .collect();
    if segments.is_empty() {
        return Ok(Risk::Write);
    }
    let listing = listed::read(router).await?;
    let mut risk = Risk::Write;
    for segment in segments {
        risk = risk.max(segment_risk(router, &listing, segment).await?);
    }
    Ok(risk)
}
