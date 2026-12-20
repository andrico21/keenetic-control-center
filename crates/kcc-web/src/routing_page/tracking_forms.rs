//! The VRRP tracking changes of the policies page.
//!
//! The Add tracking object and Attach dialogs, and the Detach and Remove actions. The routing
//! domain plans each change from what the router lists and reads it back from `show rc`; the
//! attachment, its removal and the removal of an attached object are management changes the kit
//! confirms.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    ChangeOp,
    routing::{
        descriptor::DESCRIPTOR,
        tracking::{apply::apply, model::VrrpTrack, plan},
    },
};
use kcc_i18n::keys;
use serde::Deserialize;

use super::{
    frame::interface_names,
    policy_change::{refreshed, submission},
    policy_dialogs::word,
    reply::{refused, unread},
    tracking_dialogs::{add_form, attach_form, post_to},
};
use crate::{
    WebState,
    authz::CurrentUser,
    net_change::unusable,
    page_kit::{
        action::Operation,
        change::Applied,
        confirm::Resubmit,
        request::{Params, last},
        respond::Answer,
        submit::{Formless, Invalid, Planned},
    },
};

/// An `ip-routing` object added, audited as `web.routing_track_add`.
const ADD_ROUTING: Operation =
    Operation::write(&DESCRIPTOR, "track_ip_routing", "web.routing_track_add");

/// A `list-boolean` object added, audited as `web.routing_track_add_list`.
const ADD_LIST: Operation = Operation::write(
    &DESCRIPTOR,
    "track_list_boolean",
    "web.routing_track_add_list",
);

/// An object removed, audited as `web.routing_track_remove`.
const REMOVE: Operation =
    Operation::write(&DESCRIPTOR, "track_ip_routing", "web.routing_track_remove");

/// An object attached to a VRRP group, audited as `web.routing_vrrp_attach`.
const ATTACH: Operation = Operation::write(&DESCRIPTOR, "vrrp_track", "web.routing_vrrp_attach");

/// An object taken off a VRRP group, audited as `web.routing_vrrp_detach`.
const DETACH: Operation = Operation::write(&DESCRIPTOR, "vrrp_track", "web.routing_vrrp_detach");

/// The one tracking object, and where, an action names.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct ObjectQuery {
    /// The object's id.
    #[serde(default)]
    id: String,
    /// The VRRP interface, for Detach.
    #[serde(default)]
    interface: String,
    /// The VRRP group, for Detach.
    #[serde(default)]
    group: String,
}

/// `op`, applied through the routing domain's read-back.
fn applied(op: ChangeOp) -> Planned {
    let planned = [op.clone()];
    Planned::working(&planned, move |changes, context| {
        Box::pin(async move {
            let result = apply(changes, context, &op)
                .await
                .map_err(WorkflowError::from)?;
            Ok(Applied::Cli {
                unsaved: result.unsaved,
                responses: result.responses,
            })
        })
    })
}

/// `GET /ui/r/{router}/routing/tracking/new`: the Add tracking object dialog.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn add_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = ADD_ROUTING.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let names = interface_names(&domain)
        .await
        .map_err(|message| unusable(action.locale(), &message))?;
    Ok(add_form(action.locale(), &router, &Params::default(), &names).show())
}

/// `POST /ui/r/{router}/routing/tracking/new`: adds the object and reads it back.
///
/// # Errors
///
/// Answers the dialog with its field errors (422), and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it without
// its read-back, audit entry or timer cleanup.
pub(crate) async fn add(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let routing = last(&pairs, "kind") != Some("list-boolean");
    let action = if routing { ADD_ROUTING } else { ADD_LIST }
        .open(&state, &user, &router)
        .await?;
    let locale = action.locale();
    let names = match interface_names(&action.context().await?).await {
        Ok(found) => found,
        Err(message) => return Ok(refused(action, unread(locale, &message)).await),
    };
    let values = Params::new(Vec::new(), pairs);
    let dialog = add_form(locale, &router, &values, &names);
    let resubmit = Resubmit::new(post_to(&router, "new", &[]), "#page-outcome");
    Ok(submission(action, (&values, resubmit), dialog)
        .submit_reading(
            async |submitted, _domain| {
                let id = word(submitted.text("id"))
                    .map_err(|rule| Invalid::at("id", rule))?
                    .ok_or_else(|| Invalid::at("id", keys::WEB_TRACKING_ERROR_ID))?;
                if routing {
                    let interface = submitted.text("interface").trim().to_owned();
                    if !names.contains(&interface) {
                        return Err(Invalid::at("interface", keys::WEB_ROUTING_ERROR_CHOICE).into());
                    }
                    Ok((id, interface))
                } else {
                    let composition = word(submitted.text("composition"))
                        .map_err(|rule| Invalid::at("composition", rule))?
                        .ok_or_else(|| Invalid::at("composition", keys::WEB_ROUTING_ERROR_WORD))?;
                    Ok((id, composition))
                }
            },
            async |(id, second), domain| {
                let op = if routing {
                    plan::add_ip_routing(domain, &id, &second).await?
                } else {
                    plan::add_list_boolean(domain, &id, &second).await?
                };
                Ok(applied(op))
            },
            async |domain| refreshed(domain, (&router, &user), &headers, locale).await,
        )
        .await)
}

/// `GET /ui/r/{router}/routing/tracking/attach?id=`: the Attach dialog.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn attach_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<ObjectQuery>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = ATTACH.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let names = interface_names(&domain)
        .await
        .map_err(|message| unusable(action.locale(), &message))?;
    Ok(attach_form(
        action.locale(),
        (&router, &query.id),
        &Params::default(),
        &names,
    )
    .show())
}

/// `POST /ui/r/{router}/routing/tracking/attach?id=`: attaches the object to the VRRP group
/// and reads it back; a management change.
///
/// # Errors
///
/// Answers the dialog with its field errors (422), and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it without
// its read-back, audit entry or timer cleanup.
pub(crate) async fn attach(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<ObjectQuery>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = ATTACH.open(&state, &user, &router).await?;
    let locale = action.locale();
    let names = match interface_names(&action.context().await?).await {
        Ok(found) => found,
        Err(message) => return Ok(refused(action, unread(locale, &message)).await),
    };
    let values = Params::new(Vec::new(), pairs);
    let dialog = attach_form(locale, (&router, &query.id), &values, &names);
    let resubmit = Resubmit::new(
        post_to(&router, "attach", &[("id", &query.id)]),
        "#page-outcome",
    );
    Ok(submission(action, (&values, resubmit), dialog)
        .submit_reading(
            async |submitted, _domain| {
                let interface = submitted.text("interface").trim();
                if !names.iter().any(|name| name == interface) {
                    return Err(Invalid::at("interface", keys::WEB_ROUTING_ERROR_CHOICE).into());
                }
                let number = |name: &'static str| {
                    submitted
                        .text(name)
                        .trim()
                        .parse::<u8>()
                        .ok()
                        .filter(|value| *value > 0)
                        .ok_or_else(|| Invalid::at(name, keys::WEB_ROUTING_ERROR_NUMBER))
                };
                Ok(VrrpTrack::new(
                    interface,
                    u32::from(number("group")?),
                    &query.id,
                    u32::from(number("decrement")?),
                ))
            },
            async |row, domain| Ok(applied(plan::attach(domain, &row).await?)),
            async |domain| refreshed(domain, (&router, &user), &headers, locale).await,
        )
        .await)
}

/// `POST /ui/r/{router}/routing/tracking/detach?interface=&group=&id=`: takes the object off
/// the VRRP group; a management change.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it without
// its read-back, audit entry or timer cleanup.
pub(crate) async fn detach(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<ObjectQuery>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = DETACH.open(&state, &user, &router).await?;
    let locale = action.locale();
    let params = Params::new(Vec::new(), pairs);
    let resubmit = Resubmit::new(
        post_to(
            &router,
            "detach",
            &[
                ("interface", &query.interface),
                ("group", &query.group),
                ("id", &query.id),
            ],
        ),
        "#page-outcome",
    );
    Ok(submission(action, (&params, resubmit), Formless)
        .submit_reading(
            async |_params, _domain| Ok(()),
            async |(), domain| {
                let group = query
                    .group
                    .parse::<u32>()
                    .map_err(|_error| kcc_domain::DomainError::Validation { issues: Vec::new() })?;
                let op = plan::detach(domain, &query.interface, group, &query.id).await?;
                Ok(applied(op))
            },
            async |domain| refreshed(domain, (&router, &user), &headers, locale).await,
        )
        .await)
}

/// `POST /ui/r/{router}/routing/tracking/remove?id=`: removes the object; a management
/// change while a VRRP group has it attached.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it without
// its read-back, audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<ObjectQuery>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = REMOVE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let params = Params::new(Vec::new(), pairs);
    let resubmit = Resubmit::new(
        post_to(&router, "remove", &[("id", &query.id)]),
        "#page-outcome",
    );
    Ok(submission(action, (&params, resubmit), Formless)
        .submit_reading(
            async |_params, _domain| Ok(()),
            async |(), domain| Ok(applied(plan::remove(domain, &query.id).await?)),
            async |domain| refreshed(domain, (&router, &user), &headers, locale).await,
        )
        .await)
}
