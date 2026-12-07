//! The handlers of the speed limit shared by every unregistered client.

use axum::{
    Form,
    extract::{Path, State},
    response::Response,
};
use fluent_bundle::FluentArgs;
use kcc_domain::{
    Result as DomainResult, RouterCtx, clients,
    traffic_shape::{self, model::Limit},
};
use kcc_i18n::{bundle::tr, keys};

use super::{SpeedRegion, applied, checked_shape, dialog, prefill};
use crate::{
    WebState,
    authz::CurrentUser,
    net_change::unread as net_unread,
    page_kit::{
        action::Operation,
        confirm::Resubmit,
        read_failure::domain_problem,
        request::Params,
        respond::Answer,
        submit::{Formless, Submission, rejected::Rejected},
    },
    routing_page::reply::{ConfirmDialog, Replying, unread},
};

/// The limit of unregistered clients, audited as `web.clients_unregistered_limit`.
const UNREGISTERED: Operation = Operation::write(
    &clients::DESCRIPTOR,
    "unregistered_speed_limit",
    "web.clients_unregistered_limit",
);

/// Its removal, audited as `web.clients_unregistered_limit_remove`.
const UNREGISTERED_REMOVE: Operation = Operation::write(
    &clients::DESCRIPTOR,
    "unregistered_speed_limit",
    "web.clients_unregistered_limit_remove",
);

/// The limit of unregistered clients as the router keeps it.
///
/// # Errors
///
/// Returns the read's failure.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn unregistered_limit(domain: &RouterCtx) -> DomainResult<Option<Limit>> {
    Ok(traffic_shape::read_shapes(domain).await?.unregistered)
}

/// `GET /ui/r/{router}/clients/unregistered-limit`: the dialog of the limit of unregistered
/// clients, with the limit it has now.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn open(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = UNREGISTERED.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let current = unregistered_limit(&domain)
        .await
        .map_err(|error| net_unread(action.locale(), &error))?;
    let values = prefill(current.as_ref());
    let post_to = format!("/ui/r/{router}/clients/unregistered-limit");
    Ok(dialog(
        action.locale(),
        post_to,
        keys::WEB_CLIENTS_SPEED_UNREGISTERED_TITLE,
        &values,
        None,
    )
    .show())
}

/// `POST /ui/r/{router}/clients/unregistered-limit`: checks the limit and runs it.
///
/// # Errors
///
/// Answers the dialog with its field errors (422), and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn set(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::of(form);
    let action = UNREGISTERED.open(&state, &user, &router).await?;
    let locale = action.locale();
    let post_to = format!("/ui/r/{router}/clients/unregistered-limit");
    let form_dialog = dialog(
        locale,
        post_to.clone(),
        keys::WEB_CLIENTS_SPEED_UNREGISTERED_TITLE,
        &params,
        None,
    );
    let resubmit = Resubmit::new(post_to, "#page-outcome");
    Ok(Submission::new(action, &params, form_dialog, resubmit)
        .submit(
            |typed| checked_shape(typed, false),
            async |shape, domain| {
                Ok(applied(
                    traffic_shape::plan_unregistered(domain, &shape).await?,
                ))
            },
            async |domain| SpeedRegion::read_back(domain, &router, locale).await,
        )
        .await)
}

/// `GET /ui/r/{router}/clients/unregistered-limit-remove`: asks first.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn remove_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = UNREGISTERED_REMOVE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let mut args = FluentArgs::new();
    args.set(
        "name",
        tr(locale, keys::WEB_CLIENTS_SPEED_UNREGISTERED, None),
    );
    let title = tr(locale, keys::WEB_CLIENTS_SPEED_REMOVE_TITLE, Some(&args));
    let url = format!("/ui/r/{router}/clients/unregistered-limit-remove");
    Ok(ConfirmDialog::new(locale, title, keys::WEB_OPTIONS_REMOVE_TEXT, url).show())
}

/// `POST /ui/r/{router}/clients/unregistered-limit-remove`: removes the limit, which the
/// router must list, and reads the limits back.
///
/// # Errors
///
/// Answers 404 when the router lists no such limit, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: dropped after `submit_reading` sends the change, the router may keep it
// without its read-back, audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = UNREGISTERED_REMOVE.open(&state, &user, &router).await?;
    let locale = action.locale();
    let params = Params::default();
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/clients/unregistered-limit-remove"),
        "#page-outcome",
    );
    Ok(
        Submission::new(action, &params, Replying::new(Formless), resubmit)
            .submit_reading(
                async |_params, domain| {
                    unregistered_limit(domain)
                        .await
                        .map_err(|error| unread(locale, &domain_problem(&error)))?
                        .map(drop)
                        .ok_or(Rejected::Missing)
                },
                async |(), domain| {
                    Ok(applied(
                        traffic_shape::plan_remove_unregistered(domain).await?,
                    ))
                },
                async |domain| SpeedRegion::read_back(domain, &router, locale).await,
            )
            .await,
    )
}
