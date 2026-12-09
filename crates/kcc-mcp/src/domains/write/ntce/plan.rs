//! The planning of the `kcc_ntce_write` operations other than a profile addition: the words of a
//! call become one domain plan.

use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    ntce::{
        self,
        profile::{ProfileEdit, ProfileKind},
        upstream::{Direction, Rate},
    },
};

use super::{
    super::common::{mac, needed, object, text},
    NtceInput,
};
use crate::McpFailure;

/// The profile kind named, in any letter case.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal.
pub(super) fn kind(word: Option<&str>) -> Result<ProfileKind, McpFailure> {
    ProfileKind::from_word(text(word)?).ok_or(McpFailure::InvalidArguments)
}

/// The direction named, in any letter case.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal.
fn direction(typed: Option<&str>) -> Result<Direction, McpFailure> {
    let word = text(typed)?;
    [Direction::Input, Direction::Output]
        .into_iter()
        .find(|candidate| candidate.word().eq_ignore_ascii_case(word))
        .ok_or(McpFailure::InvalidArguments)
}

/// The analyser switch named, in any letter case.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal.
fn flag(typed: Option<&str>) -> Result<ntce::qos::Flag, McpFailure> {
    let word = text(typed)?.replace('_', "-");
    ntce::qos::Flag::ALL
        .into_iter()
        .find(|candidate| candidate.word().eq_ignore_ascii_case(&word))
        .ok_or(McpFailure::InvalidArguments)
}

/// The change of a profile the call asks for.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal.
fn edit(input: &NtceInput) -> Result<ProfileEdit, McpFailure> {
    let value = || text(input.value.as_deref()).map(str::to_owned);
    Ok(match text(input.change.as_deref())? {
        "kind" => ProfileEdit::Kind(kind(input.value.as_deref())?),
        "description" => ProfileEdit::Description(Some(value()?)),
        "clear_description" => ProfileEdit::Description(None),
        "schedule" => ProfileEdit::Schedule(Some(object(input.value.as_deref())?)),
        "clear_schedule" => ProfileEdit::Schedule(None),
        "add_application" => ProfileEdit::AddApplication(value()?),
        "remove_application" => ProfileEdit::RemoveApplication(value()?),
        "add_group" => ProfileEdit::AddGroup(value()?),
        "remove_group" => ProfileEdit::RemoveGroup(value()?),
        "enable" => ProfileEdit::Enable,
        _ => return Err(McpFailure::InvalidArguments),
    })
}

/// Plans the change of an operation other than a profile addition.
///
/// # Errors
///
/// Returns an `McpFailure` naming a missing or malformed argument; a refusal of the domain
/// is the inner result.
// NOT cancel-safe: it only plans from read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
pub(super) async fn plan(
    ctx: &RouterCtx,
    input: &NtceInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let remove = input.remove;
    Ok(match input.op.as_str() {
        "qos" => ntce::plan_qos(ctx, needed(input.enabled)?).await,
        "qos_priority" => {
            let category = text(input.category.as_deref())?;
            if remove {
                ntce::plan_qos_priority_reset(ctx, category).await
            } else {
                ntce::plan_qos_priority(ctx, category, needed(input.priority)?).await
            }
        }
        "analyser_flag" => {
            ntce::plan_flag(ctx, flag(input.flag.as_deref())?, needed(input.enabled)?)
        }
        "upstream_limit" => {
            let interface = object(input.interface.as_deref())?;
            let way = direction(input.direction.as_deref())?;
            if remove {
                ntce::plan_upstream_remove(ctx, &interface, way).await
            } else {
                let rate = match (input.auto, input.rate) {
                    (Some(true), None) => Ok(Rate::Auto),
                    (Some(true), Some(_)) | (Some(false) | None, None) => {
                        return Err(McpFailure::InvalidArguments);
                    }
                    (Some(false) | None, Some(rate)) => Rate::limit(rate),
                };
                match rate {
                    Ok(chosen) => ntce::plan_upstream_limit(ctx, &interface, way, chosen).await,
                    Err(refused) => Err(refused),
                }
            }
        }
        "profile_edit" => {
            ntce::filter::plan_profile_edit(ctx, text(input.name.as_deref())?, &edit(input)?).await
        }
        "profile_remove" => {
            ntce::filter::plan_profile_remove(ctx, text(input.name.as_deref())?).await
        }
        "assign_host" => {
            let client = mac(input.mac.as_deref())?;
            if remove {
                ntce::filter::plan_remove_assign_host(ctx, client, input.profile.as_deref()).await
            } else {
                ntce::filter::plan_assign_host(ctx, client, text(input.profile.as_deref())?).await
            }
        }
        "assign_interface" => {
            let interface = object(input.interface.as_deref())?;
            if remove {
                ntce::filter::plan_remove_assign_interface(
                    ctx,
                    &interface,
                    input.profile.as_deref(),
                )
                .await
            } else {
                ntce::filter::plan_assign_interface(
                    ctx,
                    &interface,
                    text(input.profile.as_deref())?,
                )
                .await
            }
        }
        _ => return Err(McpFailure::InvalidArguments),
    })
}
