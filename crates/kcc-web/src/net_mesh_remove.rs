//! Removing a mesh member: destructive, so it needs the router name typed, then runs as an
//! ordinary change that is read back.
//!
//! A member the router does not list is 404 and sends nothing.

use axum::response::Response;
use kcc_domain::mesh;
use kcc_rci::ObjectName;

use crate::{
    net_mesh::refreshed,
    net_pages::Call,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::Resubmit,
        failure::plan_failure,
        family::Family,
        request::{Params, with_query},
        respond::Answer,
        submit::{Formless, Planned, Submission, rejected::Rejected},
    },
};

/// Removing a member, audited as `web.mesh_member_remove`.
const REMOVE: Operation =
    Operation::write(&mesh::DESCRIPTOR, "member_remove", "web.mesh_member_remove");

/// Removes `member` once the router name was typed.
///
/// # Errors
///
/// Answers 404 for a member the router does not list, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn remove(
    call: Call<'_>,
    member: &ObjectName,
    params: &Params,
) -> Result<Response, Answer> {
    let action = REMOVE
        .open(call.state(), call.user(), call.router())
        .await?;
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{}/mesh/action", call.router()),
            &[("name", member.as_str()), ("do", "remove")],
        ),
        "#page-outcome",
    );
    let locale = action.locale();
    Ok(Submission::new(action, params, Formless, resubmit)
        .submit_reading(
            async |_params, domain| {
                let members = mesh::read_members(domain).await.map_err(|error| {
                    Rejected::from(plan_failure(Family::Changes, locale, &error))
                })?;
                members
                    .iter()
                    .any(|row| row.id.as_deref() == Some(member.as_str()))
                    .then_some(())
                    .ok_or(Rejected::Missing)
            },
            async |(), domain| {
                let planned = mesh::removal::plan_remove(domain, member.as_str()).await?;
                let request = mesh::change_request(&planned)?;
                Ok(Planned::of(&[planned], Change::Cli(request)))
            },
            async |domain| refreshed(call, domain).await,
        )
        .await)
}
