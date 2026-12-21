//! Returning a service's lockout policy to the router's default: the confirmation and the
//! removal, a management change like the policy's own change.

use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use kcc_domain::system;
use kcc_i18n::{bundle::tr, keys};

use super::{item, refreshed};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        change::Change,
        confirm::{Ask, Dialog, Resubmit, Words},
        request::{Params, missing, with_query},
        respond::Answer,
        submit::{Formless, Planned, Submission},
    },
};

/// `GET /ui/r/{router}/system/security/lockout/reset?service=`: the confirmation of the
/// return to the router's default policy.
///
/// # Errors
///
/// Answers 404 for a service the page does not have, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(super) async fn dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, Vec::new());
    let service = item::service(&params).ok_or_else(missing)?;
    let action = item::operation(service)
        .open(&state, &user, &router)
        .await?;
    let locale = action.locale();
    let words = Words::new(
        tr(locale, keys::WEB_SYSTEM_SECURITY_LOCKOUT_DIALOG, None),
        tr(locale, keys::WEB_SYSTEM_SECURITY_RESET_TEXT, None),
        tr(locale, keys::WEB_SYSTEM_OPTIONS_RESET, None),
    );
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/system/security/lockout/reset"),
            &[("service", service.slug())],
        ),
        "#page-outcome",
    );
    Ok(Dialog::new(locale, words, resubmit)
        .asking(Ask::Button)
        .show())
}

/// `POST /ui/r/{router}/system/security/lockout/reset?service=`: returns the service to the
/// router's default policy; a management change asks first.
///
/// # Errors
///
/// Answers 404 for a service the page does not have, and what the kit answers when the router
/// or the permission is missing, or when no policy is configured.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(super) async fn change(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Query(query): Query<Vec<(String, String)>>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::new(query, form);
    let service = item::service(&params).ok_or_else(missing)?;
    let action = item::operation(service)
        .open(&state, &user, &router)
        .await?;
    let resubmit = Resubmit::new(
        with_query(
            &format!("/ui/r/{router}/system/security/lockout/reset"),
            &[("service", service.slug())],
        ),
        "#page-outcome",
    );
    Ok(Submission::new(action, &params, Formless, resubmit)
        .submit(
            |_params| Ok(()),
            async |(), domain| {
                let operation = system::lockout::plan_remove(domain, service).await?;
                let request = system::setting::request(&operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| refreshed(domain, &router, &user).await,
        )
        .await)
}
