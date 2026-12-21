//! Catalog-validated plans of the tracking changes.
//!
//! Each plan names only what the router lists, in the router's own spelling, and refuses
//! before anything is sent. The attachment to a VRRP group, its removal and the removal of an
//! object some group is attached to are management changes (confirmed, under the recovery
//! timer); the creation of an object and the removal of an unattached one are plain writes,
//! since an object only acts through a group it is attached to.

use alloc::vec;

use kcc_app::{permissions::Permission, workflow::CliCommand};
use kcc_catalog::{Risk, ValidationIssue};
use serde_json::{Value, json};

use super::{
    model::{TrackKind, VrrpTrack},
    read::configured,
};
use crate::{
    ChangeOp, DomainError, Result, RouterCtx, cli_token, interfaces::listed, planning::validate,
};

/// The most a VRRP group number or a decrement can be.
const MAXIMUM: u32 = 255;

/// Plans creating the object `id` that watches `interface`.
///
/// # Errors
///
/// Returns [`DomainError::InvalidCliToken`] for an id that is not one safe CLI word,
/// [`DomainError::ItemAbsent`] for an interface the router does not list,
/// [`DomainError::ItemExists`] for an id the router keeps, and the catalog's and the read's
/// errors.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only; cancellation changes nothing on the router.
#[inline]
pub async fn add_ip_routing(router: &RouterCtx, id: &str, interface: &str) -> Result<ChangeOp> {
    cli_token::validate_short(id)?;
    let checked = json!({"id": id, "interface": interface});
    drop(validate(router, "track ip-routing", &checked)?);
    let listed_id = listed::read(router).await?.row(interface)?.id;
    let line = format!("track ip-routing {id} interface {}", listed_id.as_str());
    let body = json!({"id": id, "interface": listed_id.as_str()});
    let operation = operation(router, ("track ip-routing", &body), line, Risk::Write)?;
    require_new(router, id).await?;
    Ok(operation)
}

/// Plans creating the object `id` that combines other objects by `composition`.
///
/// # Errors
///
/// As [`add_ip_routing`], with [`DomainError::InvalidCliToken`] for a composition that is not
/// one safe CLI word.
// NOT cancel-safe: see [`add_ip_routing`].
#[inline]
pub async fn add_list_boolean(router: &RouterCtx, id: &str, composition: &str) -> Result<ChangeOp> {
    cli_token::validate_short(id)?;
    cli_token::validate_short(composition)?;
    let body = json!({"id": id, "composition": composition});
    let line = format!("track list-boolean {id} {composition}");
    let operation = operation(router, ("track list-boolean", &body), line, Risk::Write)?;
    require_new(router, id).await?;
    Ok(operation)
}

/// Plans removing the object `id`: a management change when a VRRP group has it attached.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router keeps no object `id` (exact spelling),
/// and the catalog's and the read's errors.
// NOT cancel-safe: see [`add_ip_routing`].
#[inline]
pub async fn remove(router: &RouterCtx, id: &str) -> Result<ChangeOp> {
    drop(validate(
        router,
        "track ip-routing",
        &json!({"id": id, "no": true}),
    )?);
    let found = configured(router).await?;
    let object = found
        .objects
        .iter()
        .find(|object| object.id == id)
        .ok_or(DomainError::ItemAbsent)?;
    let attached = found.attachments.iter().any(|row| row.track == id);
    let keyword = object.kind.keyword();
    let path = match object.kind {
        TrackKind::IpRouting(_) => "track ip-routing",
        TrackKind::ListBoolean(_) => "track list-boolean",
    };
    operation(
        router,
        (path, &json!({"id": id, "no": true})),
        format!("no track {keyword} {id}"),
        if attached {
            Risk::Management
        } else {
            Risk::Write
        },
    )
}

/// Plans attaching the object `attachment.track` to the VRRP group of `attachment.interface`
/// with `attachment.decrement`, or changing the decrement of an attachment the group has.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a group or a decrement outside `1..=255`,
/// [`DomainError::ItemAbsent`] for an interface, group or object the router does not list,
/// [`DomainError::ItemExists`] when the group has the object attached with that decrement
/// already, and the catalog's and the read's errors.
// NOT cancel-safe: see [`add_ip_routing`].
#[inline]
pub async fn attach(router: &RouterCtx, attachment: &VrrpTrack) -> Result<ChangeOp> {
    for (field, number) in [
        ("group", attachment.group),
        ("decrement", attachment.decrement),
    ] {
        if !(1..=MAXIMUM).contains(&number) {
            return Err(invalid(field));
        }
    }
    cli_token::validate_short(&attachment.track)?;
    let checked = json!({
        "group": attachment.group,
        "track": attachment.track,
        "decrement": attachment.decrement,
    });
    drop(validate(router, "interface vrrp group track", &checked)?);
    let listed_id = listed::read(router).await?.row(&attachment.interface)?.id;
    let resolved = VrrpTrack::new(
        listed_id.as_str(),
        attachment.group,
        &attachment.track,
        attachment.decrement,
    );
    let found = configured(router).await?;
    if !found
        .groups
        .contains(&(resolved.interface.clone(), resolved.group))
        || !found
            .objects
            .iter()
            .any(|object| object.id == resolved.track)
    {
        return Err(DomainError::ItemAbsent);
    }
    if found.attachments.contains(&resolved) {
        return Err(DomainError::ItemExists);
    }
    let body = json!({
        "group": resolved.group,
        "track": resolved.track,
        "decrement": resolved.decrement,
    });
    operation(
        router,
        ("interface vrrp group track", &body),
        resolved.words().join(" "),
        Risk::Management,
    )
}

/// Plans taking the object `track` off the VRRP group `group` of `interface`.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router lists no such interface or no such
/// attachment (exact spelling), and the catalog's and the read's errors.
// NOT cancel-safe: see [`add_ip_routing`].
#[inline]
pub async fn detach(
    router: &RouterCtx,
    interface: &str,
    group: u32,
    track: &str,
) -> Result<ChangeOp> {
    let checked = json!({"group": group, "track": track, "no": true});
    drop(validate(router, "interface vrrp group track", &checked)?);
    let listed_id = listed::read(router).await?.row(interface)?.id;
    let held = configured(router)
        .await?
        .attachments
        .into_iter()
        .find(|row| row.interface == listed_id.as_str() && row.group == group && row.track == track)
        .ok_or(DomainError::ItemAbsent)?;
    let body = json!({"group": held.group, "track": held.track, "no": true});
    operation(
        router,
        ("interface vrrp group track", &body),
        format!("no {}", held.key().join(" ")),
        Risk::Management,
    )
}

/// Refuses an id the router keeps already.
///
/// # Errors
///
/// [`DomainError::ItemExists`], and the read's errors.
// NOT cancel-safe: see [`add_ip_routing`].
async fn require_new(router: &RouterCtx, id: &str) -> Result<()> {
    if configured(router)
        .await?
        .objects
        .iter()
        .any(|object| object.id == id)
    {
        return Err(DomainError::ItemExists);
    }
    Ok(())
}

/// The plan of the single line `line`, the catalog `request` of which is `(path, body)`.
///
/// # Errors
///
/// The catalog's refusal ([`DomainError::Validation`]), and a line that is not one safe
/// command ([`DomainError::InvalidResponse`]).
fn operation(
    router: &RouterCtx,
    request: (&str, &Value),
    line: String,
    risk: Risk,
) -> Result<ChangeOp> {
    let (path, body) = request;
    let mut plan = ChangeOp::new(Vec::new(), vec![], risk, Permission::Write, false);
    plan.push(CliCommand::new(line, validate(router, path, body)?)?);
    Ok(plan)
}

/// The catalog refusal of the value `field`.
fn invalid(field: &str) -> DomainError {
    DomainError::Validation {
        issues: vec![ValidationIssue::InvalidValue {
            field: field.to_owned(),
        }],
    }
}
