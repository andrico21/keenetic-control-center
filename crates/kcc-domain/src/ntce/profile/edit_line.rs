//! The line of one change of an application filter profile that exists.

use serde_json::json;

use super::{MAX_DESCRIPTION, PROFILE_WORDS, ProfileEdit, known, scheduled};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token,
    ntce::{browse::Table, configured::Profile, line},
};

/// Whether the profile lists `member`, against what the change does with it.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] for a removal of a rule the profile lacks and
/// [`DomainError::ItemExists`] for an addition of one it has.
fn rule(held: &[String], member: &str, add: bool) -> Result<()> {
    match (held.iter().any(|name| name == member), add) {
        (false, false) => Err(DomainError::ItemAbsent),
        (true, true) => Err(DomainError::ItemExists),
        (true, false) | (false, true) => Ok(()),
    }
}

/// The line of `change` to the profile `profile`, and the number of leading words that name
/// what the line sets.
///
/// # Errors
///
/// As [`edit`].
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn planned(
    router: &RouterCtx,
    profile: &Profile,
    change: &ProfileEdit,
) -> Result<(ChangeOp, usize)> {
    let head = format!("ntce filter profile {}", line::name(&profile.name)?);
    Ok(match change {
        ProfileEdit::Kind(kind) => (
            line::one(router, &format!("{head} type {}", kind.word()))?,
            PROFILE_WORDS + 1,
        ),
        ProfileEdit::Description(Some(text)) => {
            if text.len() > MAX_DESCRIPTION {
                return Err(line::invalid("description"));
            }
            let quoted = cli_token::quoted_text(text)?;
            let body = json!({"name": profile.name, "description": text});
            let operation = line::bound(
                router,
                "ntce filter profile description",
                &body,
                format!("{head} description {quoted}"),
            )?;
            (operation, PROFILE_WORDS + 1)
        }
        ProfileEdit::Description(None) => {
            let _held: &String = profile
                .description
                .as_ref()
                .ok_or(DomainError::ItemAbsent)?;
            (
                line::one(router, &format!("no {head} description"))?,
                PROFILE_WORDS + 1,
            )
        }
        ProfileEdit::Schedule(Some(schedule)) => {
            scheduled(router, schedule).await?;
            (
                line::one(router, &format!("{head} schedule {schedule}"))?,
                PROFILE_WORDS + 1,
            )
        }
        ProfileEdit::Schedule(None) => {
            let _held: &String = profile.schedule.as_ref().ok_or(DomainError::ItemAbsent)?;
            (
                line::one(router, &format!("no {head} schedule"))?,
                PROFILE_WORDS + 1,
            )
        }
        ProfileEdit::AddApplication(member) => {
            rule(&profile.applications, member, true)?;
            let word = known(router, Table::Applications, "application", member).await?;
            (
                line::one(router, &format!("{head} application {word}"))?,
                PROFILE_WORDS + 2,
            )
        }
        ProfileEdit::RemoveApplication(member) => {
            rule(&profile.applications, member, false)?;
            let word = line::name(member)?;
            (
                line::one(router, &format!("no {head} application {word}"))?,
                PROFILE_WORDS + 2,
            )
        }
        ProfileEdit::AddGroup(member) => {
            rule(&profile.groups, member, true)?;
            let word = known(router, Table::Groups, "group", member).await?;
            (
                line::one(router, &format!("{head} group {word}"))?,
                PROFILE_WORDS + 2,
            )
        }
        ProfileEdit::RemoveGroup(member) => {
            rule(&profile.groups, member, false)?;
            let word = line::name(member)?;
            (
                line::one(router, &format!("no {head} group {word}"))?,
                PROFILE_WORDS + 2,
            )
        }
        ProfileEdit::Enable => {
            if profile.enabled == Some(true) {
                return Err(DomainError::ItemExists);
            }
            (
                line::one(router, &format!("{head} enable"))?,
                PROFILE_WORDS + 1,
            )
        }
    })
}
