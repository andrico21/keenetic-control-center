//! The actions of the mesh settings: a flag is switched, a value is chosen in a dialog or
//! removed.
//!
//! Every action opens its operation (permission and router scope, checked again here: a
//! hidden control is not a permission check), plans it with the domain, and runs it through
//! the change workflow, which reads the exact line back. The backhaul and the conditional
//! broadcast take the management class when they are switched on, so the kit asks first.
//! A removal of a value the router does not keep is refused with nothing sent.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{
    DomainError, RouterCtx, components,
    mesh::{self, settings::MeshSetting},
};
use kcc_i18n::keys;

mod dialog;

use self::dialog::{Kind, choices, dialog};
use crate::{
    WebState,
    authz::CurrentUser,
    net_change::{refreshed, unread},
    net_pages::{Call, Tab},
    page_kit::{
        action::Operation,
        change::Change,
        confirm::Resubmit,
        request::{Params, missing},
        respond::Answer,
        submit::{Formless, Invalid, Planned, Submission},
    },
};

/// Shutting the backhaul down or bringing it back, audited as `web.mesh_backhaul`.
const BACKHAUL: Operation =
    Operation::write(&mesh::DESCRIPTOR, "backhaul_shutdown", "web.mesh_backhaul");

/// Switching the conditional broadcast, audited as `web.mesh_auto_ap`.
const BROADCAST: Operation =
    Operation::write(&mesh::DESCRIPTOR, "auto_ap_shutdown", "web.mesh_auto_ap");

/// Switching automatic updates, audited as `web.mesh_auto_update`.
const AUTO_UPDATE: Operation = Operation::write(
    &components::DESCRIPTOR,
    "auto_update",
    "web.mesh_auto_update",
);

/// `POST /ui/r/{router}/mesh/setting?do=backhaul|ap|update&on=true|false`: switches one
/// flag; switching the backhaul or the broadcast on asks first.
///
/// # Errors
///
/// Answers 404 for a flag or state the page does not offer, and what the kit answers when
/// the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn flag(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let on = match params.get("on") {
        Some("true") => true,
        Some("false") => false,
        Some(_) | None => return Err(missing()),
    };
    let which = params.get("do").map(str::to_owned);
    let operation = match which.as_deref() {
        Some("backhaul") => BACKHAUL,
        Some("ap") => BROADCAST,
        Some("update") => AUTO_UPDATE,
        Some(_) | None => return Err(missing()),
    };
    let action = operation.open(&state, &user, &router).await?;
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Mesh);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/mesh/setting")),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, Formless, resubmit)
        .submit(
            |_params| Ok(()),
            async |(), domain| match which.as_deref() {
                Some("backhaul") => setting(domain, &MeshSetting::BackhaulShutdown(on)).await,
                Some("ap") => setting(domain, &MeshSetting::AutoApShutdown(on)).await,
                _ => {
                    let planned = components::auto_update::plan_enabled(domain, on)?;
                    let request = components::change_request(&planned)?;
                    Ok(Planned::of(&[planned], Change::Cli(request)))
                }
            },
            async |domain| refreshed(call, domain).await,
        )
        .await)
}

/// The change of one mesh setting, planned with the mesh domain.
///
/// # Errors
///
/// Returns the domain's refusal: an unlisted member, a missing channel, a word the catalog
/// does not take.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn setting(domain: &RouterCtx, wanted: &MeshSetting) -> Result<Planned, DomainError> {
    let planned = mesh::settings::plan_setting(domain, wanted).await?;
    let request = mesh::change_request(&planned)?;
    Ok(Planned::of(&[planned], Change::Cli(request)))
}

/// `GET /ui/r/{router}/mesh/value?do=channel|schedule|member&name=`: the dialog that
/// chooses an update channel or schedule.
///
/// # Errors
///
/// Answers 404 for a kind the page does not offer, and what the kit answers when the
/// router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn value_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, Vec::new());
    let kind = Kind::of(&params).ok_or_else(missing)?;
    let member = (kind == Kind::Member)
        .then(|| params.object("name"))
        .transpose()?;
    let action = kind.operation().open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let options = choices(&domain, kind, member.as_ref())
        .await
        .map_err(|error| unread(action.locale(), &error))?;
    Ok(dialog(
        (&router, member.as_ref(), action.locale()),
        kind,
        (options, String::new()),
    )
    .show())
}

/// `POST /ui/r/{router}/mesh/value?do=channel|schedule|member&name=`: sets the chosen
/// value.
///
/// # Errors
///
/// Answers the dialog with its field error (422) for an empty choice, 404 for a kind the
/// page does not offer, and what the kit answers when the router or the permission is
/// missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn value(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let kind = Kind::of(&params).ok_or_else(missing)?;
    let member = (kind == Kind::Member)
        .then(|| params.object("name"))
        .transpose()?;
    let action = kind.operation().open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let options = choices(&domain, kind, member.as_ref())
        .await
        .map_err(|error| unread(action.locale(), &error))?;
    let shown = dialog(
        (&router, member.as_ref(), action.locale()),
        kind,
        (options, params.text("value").to_owned()),
    )
    .refusing_at("value");
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Mesh);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/mesh/value")),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, shown, resubmit)
        .submit(
            |typed| {
                let chosen = typed.text("value").to_owned();
                (!chosen.is_empty())
                    .then_some(chosen)
                    .ok_or_else(|| Invalid::at("value", keys::WEB_MESH_VALUE_ERROR))
            },
            async |chosen, ctx| match (kind, member.as_ref()) {
                (Kind::Member, Some(id)) => {
                    setting(
                        ctx,
                        &MeshSetting::MemberChannel {
                            member: id.as_str().to_owned(),
                            channel: Some(chosen),
                        },
                    )
                    .await
                }
                (Kind::Schedule, _) => {
                    let planned = components::plan_auto_update_schedule(ctx, &chosen)?;
                    let request = components::change_request(&planned)?;
                    Ok(Planned::of(&[planned], Change::Cli(request)))
                }
                (Kind::Channel | Kind::Member, _) => {
                    let planned = components::plan_auto_update_channel(ctx, &chosen)?;
                    let request = components::change_request(&planned)?;
                    Ok(Planned::of(&[planned], Change::Cli(request)))
                }
            },
            async |ctx| refreshed(call, ctx).await,
        )
        .await)
}

/// `POST /ui/r/{router}/mesh/remove?do=channel|schedule|member&name=`: removes a value the
/// router keeps, with the same permission as setting it; one it does not keep is refused
/// with nothing sent.
///
/// # Errors
///
/// Answers 404 for a kind the page does not offer, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let kind = Kind::of(&params).ok_or_else(missing)?;
    let member = (kind == Kind::Member)
        .then(|| params.object("name"))
        .transpose()?;
    let action = kind.operation().open(&state, &user, &router).await?;
    let call = Call::new(&state, &user, &router, &headers).on(Tab::Mesh);
    let resubmit = Resubmit::new(
        params.again(&format!("/ui/r/{router}/mesh/remove")),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, Formless, resubmit)
        .submit(
            |_params| Ok(()),
            async |(), ctx| match (kind, member.as_ref()) {
                (Kind::Member, Some(id)) => {
                    setting(
                        ctx,
                        &MeshSetting::MemberChannel {
                            member: id.as_str().to_owned(),
                            channel: None,
                        },
                    )
                    .await
                }
                (Kind::Schedule, _) => {
                    removed(ctx, components::auto_update::plan_schedule_clear(ctx)?).await
                }
                (Kind::Channel | Kind::Member, _) => {
                    removed(ctx, components::auto_update::plan_channel_reset(ctx)?).await
                }
            },
            async |ctx| refreshed(call, ctx).await,
        )
        .await)
}

/// A removal of an automatic-update value, once the router is read to keep it.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when the router keeps no such value.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn removed(
    domain: &RouterCtx,
    planned: kcc_domain::ChangeOp,
) -> Result<Planned, DomainError> {
    components::auto_update::require_listed(domain, &planned).await?;
    let request = components::change_request(&planned)?;
    Ok(Planned::of(&[planned], Change::Cli(request)))
}
