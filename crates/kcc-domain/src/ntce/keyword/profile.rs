//! Keyword filter profiles: the description, keyword group, schedule and switch of one profile
//! that exists, and its removal.
//!
//! A profile is named exactly as the router lists it, a keyword group exactly as the router
//! lists it. A profile a client or a segment is assigned is not removed: the assignment would
//! be left naming nothing.

use alloc::collections::BTreeSet;

use kcc_catalog::Risk;
use kcc_rci::ObjectName;
use serde_json::json;

use super::{
    configured::{Configuration, Profile},
    installed,
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token,
    interfaces::listed,
    ntce::{assign::segment_risk, line, profile as application, profile::MAX_DESCRIPTION as MAX},
    planning,
};

/// The lines of the profiles: `ip hotspot filter profile <name> ...`.
pub(super) const FAMILY: &[&str] = &["ip", "hotspot", "filter", "profile"];

/// How many leading words of a profile's line name the profile.
pub(super) const PROFILE_WORDS: usize = 5;

/// The longest description kcc writes, in bytes.
pub const MAX_DESCRIPTION: usize = MAX;

/// One change of a profile that exists.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub enum ProfileEdit {
    /// Set the description, or clear it.
    Description(Option<String>),
    /// Block the keyword group of this name, or none.
    ObjectGroup(Option<String>),
    /// Hold the profile during a schedule, or always.
    Schedule(Option<ObjectName>),
    /// Switch the profile on or off.
    Enabled(bool),
}

/// The profile of `held` that is named exactly `name`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists none and
/// [`DomainError::ItemAmbiguous`] when it lists it twice.
pub(super) fn pick<'held>(held: &'held Configuration, name: &str) -> Result<&'held Profile> {
    planning::only(held.profiles.iter().filter(|row| row.name == name))
}

/// Whether a client or a segment is assigned `profile`.
pub(super) fn is_assigned(held: &Configuration, profile: &str) -> bool {
    held.assignments
        .hosts
        .iter()
        .map(|row| row.profile.as_str())
        .chain(
            held.assignments
                .interfaces
                .iter()
                .map(|row| row.profile.as_str()),
        )
        .any(|name| name == profile)
}

/// `group` once the router lists a keyword group of exactly that name.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] for a name that is not one plain word and
/// [`DomainError::Validation`] with an invalid `object_group` member when none is listed.
pub(super) fn group<'name>(held: &Configuration, group: &'name str) -> Result<&'name str> {
    let word = line::name(group)?;
    let listed: BTreeSet<&str> = held.groups.iter().map(|row| row.name.as_str()).collect();
    if listed.contains(word) {
        Ok(word)
    } else {
        Err(line::invalid("object_group"))
    }
}

/// The text of a description as a quoted word, once it is within [`MAX_DESCRIPTION`] bytes.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] with an invalid `description` member for a longer text and
/// [`DomainError::InvalidCliToken`] for one the CLI cannot carry.
pub(super) fn description(text: &str) -> Result<String> {
    if text.len() > MAX_DESCRIPTION {
        return Err(line::invalid("description"));
    }
    cli_token::quoted_text(text)
}

/// The risk of changing `profile`: the highest management risk of the segments it is assigned
/// to, and an ordinary write when it is assigned to none.
///
/// # Errors
///
/// Returns the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn risk(router: &RouterCtx, held: &Configuration, profile: &Profile) -> Result<Risk> {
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

/// Refuses a change that sets what the profile already holds, or clears what it lacks.
///
/// # Errors
///
/// Returns [`DomainError::ItemExists`] for a value it has and [`DomainError::ItemAbsent`] for
/// nothing to clear.
fn changes(profile: &Profile, change: &ProfileEdit) -> Result<()> {
    let (held, new) = match change {
        ProfileEdit::Description(text) => (profile.description.as_deref(), text.as_deref()),
        ProfileEdit::ObjectGroup(group) => (profile.object_group.as_deref(), group.as_deref()),
        ProfileEdit::Schedule(schedule) => (
            profile.schedule.as_deref(),
            schedule.as_ref().map(ObjectName::as_str),
        ),
        ProfileEdit::Enabled(on) => {
            return match (profile.enabled == *on, *on) {
                (false, _) => Ok(()),
                (true, true) => Err(DomainError::ItemExists),
                (true, false) => Err(DomainError::ItemAbsent),
            };
        }
    };
    match (held, new) {
        (None, None) => Err(DomainError::ItemAbsent),
        (Some(old), Some(text)) if old == text => Err(DomainError::ItemExists),
        (Some(_) | None, Some(_) | None) => Ok(()),
    }
}

/// The line of `change` to `profile`.
///
/// # Errors
///
/// As [`edit`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn planned(
    router: &RouterCtx,
    held: &Configuration,
    profile: &Profile,
    change: &ProfileEdit,
) -> Result<ChangeOp> {
    let prefix = format!("ip hotspot filter profile {}", line::name(&profile.name)?);
    match change {
        ProfileEdit::Description(Some(text)) => line::bound(
            router,
            "ip hotspot filter profile description",
            &json!({"name": profile.name, "description": text}),
            format!("{prefix} description {}", description(text)?),
        ),
        ProfileEdit::Description(None) => line::one(router, &format!("no {prefix} description")),
        ProfileEdit::ObjectGroup(Some(name)) => {
            let word = group(held, name)?;
            line::one(router, &format!("{prefix} object-group {word}"))
        }
        ProfileEdit::ObjectGroup(None) => line::one(router, &format!("no {prefix} object-group")),
        ProfileEdit::Schedule(Some(schedule)) => {
            application::scheduled(router, schedule).await?;
            line::one(router, &format!("{prefix} schedule {schedule}"))
        }
        ProfileEdit::Schedule(None) => line::one(router, &format!("no {prefix} schedule")),
        ProfileEdit::Enabled(true) => line::one(router, &format!("{prefix} enable")),
        ProfileEdit::Enabled(false) => line::one(router, &format!("no {prefix} enable")),
    }
}

/// Plans one change of the profile `name`.
///
/// # Errors
///
/// As [`super::plan_edit`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn edit(router: &RouterCtx, name: &str, change: &ProfileEdit) -> Result<ChangeOp> {
    let held = installed(router).await?;
    let profile = pick(&held, name)?;
    changes(profile, change)?;
    let plan = planned(router, &held, profile, change).await?;
    let mut operation = line::around(router, plan, FAMILY, PROFILE_WORDS + 1).await?;
    operation.risk = operation.risk.max(risk(router, &held, profile).await?);
    Ok(operation)
}

/// Plans removing the profile `name`.
///
/// # Errors
///
/// As [`super::plan_remove`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn remove(router: &RouterCtx, name: &str) -> Result<ChangeOp> {
    let held = installed(router).await?;
    let profile = pick(&held, name)?;
    if is_assigned(&held, &profile.name) {
        return Err(DomainError::FilterProfileInUse);
    }
    let operation = line::one(
        router,
        &format!(
            "no ip hotspot filter profile {}",
            line::name(&profile.name)?
        ),
    )?;
    line::around(router, operation, FAMILY, PROFILE_WORDS).await
}
