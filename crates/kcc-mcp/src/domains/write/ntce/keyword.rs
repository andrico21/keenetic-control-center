//! The keyword filter operations of `kcc_ntce_write` (`ip hotspot filter`): the words of a call
//! become one domain plan, and a profile addition runs as the domain's compensating protocol.

use kcc_domain::{
    ChangeOp, DomainError, RouterCtx,
    ntce::keyword::{
        self,
        add::{ProfileAddError, ProfileSpec},
        profile::ProfileEdit,
    },
};
use serde_json::Value;

use super::{
    super::common::{Opened, applied, apply, mac, object, text},
    NtceInput,
};
use crate::{KccMcp, McpFailure, support::errors::map_domain};

/// The change of a keyword filter profile the call asks for.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal.
fn edit(input: &NtceInput) -> Result<ProfileEdit, McpFailure> {
    let value = || text(input.value.as_deref()).map(str::to_owned);
    Ok(match text(input.change.as_deref())? {
        "description" => ProfileEdit::Description(Some(value()?)),
        "clear_description" => ProfileEdit::Description(None),
        "object_group" => ProfileEdit::ObjectGroup(Some(value()?)),
        "clear_object_group" => ProfileEdit::ObjectGroup(None),
        "schedule" => ProfileEdit::Schedule(Some(object(input.value.as_deref())?)),
        "clear_schedule" => ProfileEdit::Schedule(None),
        "enable" => ProfileEdit::Enabled(true),
        "disable" => ProfileEdit::Enabled(false),
        _ => return Err(McpFailure::InvalidArguments),
    })
}

/// Plans the keyword filter operation other than a profile addition.
///
/// # Errors
///
/// Returns an `McpFailure` naming a missing or malformed argument; a refusal of the domain is
/// the inner result.
// NOT cancel-safe: it only plans from read requests, but it may sign in first, and a sign-in
// dropped mid-way can leave an orphaned router session.
pub(super) async fn plan(
    ctx: &RouterCtx,
    input: &NtceInput,
) -> Result<Result<ChangeOp, DomainError>, McpFailure> {
    let remove = input.remove;
    Ok(match input.op.as_str() {
        "keyword_profile_edit" => {
            keyword::plan_edit(ctx, text(input.name.as_deref())?, &edit(input)?).await
        }
        "keyword_profile_remove" => keyword::plan_remove(ctx, text(input.name.as_deref())?).await,
        "keyword_assign_host" => {
            let client = mac(input.mac.as_deref())?;
            if remove {
                keyword::plan_remove_assign_host(ctx, client, input.profile.as_deref()).await
            } else {
                keyword::plan_assign_host(ctx, client, text(input.profile.as_deref())?).await
            }
        }
        "keyword_assign_interface" => {
            let interface = object(input.interface.as_deref())?;
            if remove {
                keyword::plan_remove_assign_interface(ctx, &interface, input.profile.as_deref())
                    .await
            } else {
                keyword::plan_assign_interface(ctx, &interface, text(input.profile.as_deref())?)
                    .await
            }
        }
        _ => return Err(McpFailure::InvalidArguments),
    })
}

/// Adds the keyword filter profile the call describes: built and read back, then switched on
/// when asked, and removed again when a change fails and the profile still holds what the
/// addition set.
///
/// # Errors
///
/// Returns an `McpFailure` naming the refusal or failure to report to the client.
// NOT cancel-safe: dropped between the changes, the router keeps what was sent and the removal
// never runs.
pub(super) async fn add(
    server: &KccMcp,
    opened: &Opened,
    input: &NtceInput,
) -> Result<Value, McpFailure> {
    let name = text(input.name.as_deref())?;
    let mut spec = ProfileSpec::new(name.to_owned());
    spec.description.clone_from(&input.description);
    spec.object_group.clone_from(&input.object_group);
    spec.schedule = input
        .schedule
        .as_deref()
        .map(|schedule| object(Some(schedule)))
        .transpose()?;
    spec.enabled = input.enabled.unwrap_or(false);
    let operation = keyword::plan_add(&opened.2, &spec)
        .await
        .map_err(map_domain)?;
    let result = apply(
        server,
        opened,
        (&operation, input.confirm, async |changes| {
            keyword::apply_add(changes, &opened.2, &spec)
                .await
                .map_err(|error: ProfileAddError| super::add_failure(name, error.left(), error))
        }),
    )
    .await?;
    Ok(applied(result.unsaved, &result.audit))
}
