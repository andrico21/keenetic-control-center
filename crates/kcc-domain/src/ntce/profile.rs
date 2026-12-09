//! Application filter profiles: the kind, description, schedule and rules of one profile that
//! exists, and its removal.
//!
//! A profile is named exactly as the router lists it. A rule names an application or group
//! the router's tables list, by its short name. A profile a client or a segment is assigned
//! is not removed: the assignment would be left naming nothing.

use alloc::collections::BTreeSet;

use kcc_rci::ObjectName;

use self::{assigned::keep_nameable, edit_line::planned};
use super::{
    browse::{self, Table},
    configured::{self, Configuration, Profile},
    line,
};
use crate::{ChangeOp, DomainError, Result, RouterCtx, planning, schedules::read_schedules};

mod assigned;
mod edit_line;

/// The lines of the profiles: `ntce filter profile <name> ...`.
const FAMILY: &[&str] = &["ntce", "filter", "profile"];

/// How many leading words of a profile's line name the profile.
const PROFILE_WORDS: usize = 4;

/// The longest description kcc writes, in bytes.
pub const MAX_DESCRIPTION: usize = 256;

/// Whether a profile blocks what it names or allows only that.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub enum ProfileKind {
    /// A blacklist: the applications and groups it names are blocked.
    Deny,
    /// A whitelist: only the applications and groups it names are allowed.
    Permit,
}

impl ProfileKind {
    /// The router's word for the kind.
    #[inline]
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Permit => "permit",
        }
    }

    /// The kind the router word `word` names, in any letter case.
    #[inline]
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        [Self::Deny, Self::Permit]
            .into_iter()
            .find(|kind| kind.word().eq_ignore_ascii_case(word))
    }
}

/// One change of a profile that exists.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub enum ProfileEdit {
    /// Block or allow only what the profile names.
    Kind(ProfileKind),
    /// Set the description, or clear it.
    Description(Option<String>),
    /// Hold the profile during a schedule, or always.
    Schedule(Option<ObjectName>),
    /// Add the application with this short name.
    AddApplication(String),
    /// Remove the application with this short name.
    RemoveApplication(String),
    /// Add the group with this short name.
    AddGroup(String),
    /// Remove the group with this short name.
    RemoveGroup(String),
    /// Switch the profile on; the router has no line that switches it off again.
    Enable,
}

/// Whether a client or a segment is assigned `profile`.
pub(super) fn is_assigned(held: &Configuration, profile: &Profile) -> bool {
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
        .any(|name| name == profile.name)
}

/// Whether a profile of `kind` that names `rules` applications and groups is a whitelist that
/// allows nothing: it would block everything of its assignee.
pub(super) fn allows_nothing(kind: Option<&str>, rules: usize) -> bool {
    rules == 0 && kind.and_then(ProfileKind::from_word) == Some(ProfileKind::Permit)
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

/// `member` once `listed`, the short names of a table, holds a row of that name.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] for a name that is not one plain word and
/// [`DomainError::Validation`] with an invalid `field` member when `listed` holds none.
pub(super) fn named<'name>(
    listed: &BTreeSet<String>,
    field: &str,
    member: &'name str,
) -> Result<&'name str> {
    let word = line::name(member)?;
    if listed.contains(word) {
        Ok(word)
    } else {
        Err(line::invalid(field))
    }
}

/// `member` once the router's table lists a row of that short name: one read of the table.
///
/// # Errors
///
/// As [`named`], and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request.
pub(super) async fn known<'name>(
    router: &RouterCtx,
    table: Table,
    field: &str,
    member: &'name str,
) -> Result<&'name str> {
    let word = line::name(member)?;
    named(&browse::short_names(router, table).await?, field, word)
}

/// Refuses a schedule the router does not list.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] with an invalid `schedule` member when it lists none,
/// and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single read request.
pub(super) async fn scheduled(router: &RouterCtx, schedule: &ObjectName) -> Result<()> {
    let listed = read_schedules(router)
        .await?
        .iter()
        .any(|row| row.name.as_deref() == Some(schedule.as_str()));
    if listed {
        Ok(())
    } else {
        Err(line::invalid("schedule"))
    }
}

/// Plans one change of the profile `name`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such profile, or nothing to
/// remove; [`DomainError::ItemExists`] for a rule it has or a profile already on;
/// [`DomainError::Validation`] for an application, group or schedule the router does not list,
/// for a change that leaves an assigned profile a whitelist that names nothing and when the
/// catalog refuses the line; [`DomainError::InvalidCliToken`] for a word that is not one plain
/// token; and the read's errors.
///
/// The plan is a management change when the profile is assigned to a segment whose management
/// verdict says so: the filter acts on every client behind it.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn edit(router: &RouterCtx, name: &str, change: &ProfileEdit) -> Result<ChangeOp> {
    let held = configured::read(router).await?;
    let profile = pick(&held, name)?;
    let (line_plan, identity) = planned(router, profile, change).await?;
    keep_nameable(&held, profile, change)?;
    let mut operation = line::around(router, line_plan, FAMILY, identity).await?;
    operation.risk = operation
        .risk
        .max(assigned::risk(router, &held, profile).await?);
    Ok(operation)
}

/// Plans removing the profile `name`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such profile,
/// [`DomainError::FilterProfileInUse`] while a client or a segment is assigned it,
/// [`DomainError::Validation`] when the catalog refuses the line, and the read's errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn remove(router: &RouterCtx, name: &str) -> Result<ChangeOp> {
    let held = configured::read(router).await?;
    let profile = pick(&held, name)?;
    if is_assigned(&held, profile) {
        return Err(DomainError::FilterProfileInUse);
    }
    let operation = line::one(
        router,
        &format!("no ntce filter profile {}", line::name(&profile.name)?),
    )?;
    line::around(router, operation, FAMILY, PROFILE_WORDS).await
}
