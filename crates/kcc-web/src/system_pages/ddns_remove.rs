//! The dynamic DNS page's Remove profile dialog and its submission.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::dyndns::{self, plan};
use kcc_i18n::keys;

use super::{ddns::Viewer, ddns_actions::named};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::TypedNameForm,
        failure::plan_failure,
        family::Family,
        removal::Removal,
        request::{shown_query, with_query},
        respond::Answer,
        submit::{Planned, rejected::Rejected},
    },
};

/// Removing a profile, audited as `web.ddns_remove`.
const REMOVE: Operation = Operation::write(&dyndns::DESCRIPTOR, "remove", "web.ddns_remove");

/// The removal of the profile `name` on `router`.
fn removal<'name>(router: &str, name: &'name str) -> Removal<'name> {
    Removal::new(
        REMOVE,
        with_query(
            &format!("/ui/r/{router}/system/ddns/remove"),
            &[("name", name)],
        ),
        name,
        (keys::WEB_DDNS_REMOVE_TITLE, keys::WEB_DDNS_REMOVE_TEXT),
    )
}

/// `GET /ui/r/{router}/system/ddns/remove?name=`: asks for the profile's name.
///
/// # Errors
///
/// Answers 404 for a request without a profile name, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn remove_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let name = named(&query)?;
    removal(&router, name.as_str())
        .ask(&state, &user, &router)
        .await
}

/// `POST /ui/r/{router}/system/ddns/remove?name=`: removes the profile once its name is typed
/// back.
///
/// # Errors
///
/// Answers the dialog again (422) when the typed name does not match, 404 for a profile the
/// router does not list, and what the kit answers when the router or the permission is
/// missing.
// NOT cancel-safe: dropped after the change is sent, the router may keep it without its read-back,
// audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(form): Form<TypedNameForm>,
) -> Result<Response, Answer> {
    let name = named(&query)?;
    let locale = user.locale();
    removal(&router, name.as_str())
        .remove(
            (&state, &user, &router),
            &form,
            (
                async |ctx| {
                    let rows = dyndns::read::profiles(ctx).await.map_err(|error| {
                        Rejected::from(plan_failure(Family::Changes, locale, &error))
                    })?;
                    Ok(rows.iter().any(|row| row.name == name.as_str()))
                },
                async |ctx| {
                    let operation = plan::plan_remove(ctx, &name).await?;
                    let request = dyndns::change_request(&operation);
                    Ok(Planned::of(&[operation], Change::Cli(request)))
                },
                async |ctx| {
                    Viewer::new(&user, &router, shown_query(&headers))
                        .refreshed(ctx)
                        .await
                },
            ),
        )
        .await
}
