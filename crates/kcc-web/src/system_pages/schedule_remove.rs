//! Removing a schedule: the schedules table opens a confirmation that asks for the schedule's
//! name typed back, then removes that one schedule through the change workflow and reads the
//! table back.
//!
//! A schedule the router does not list is 404, and so is a confirmation that names another
//! schedule; a schedule a client, rule or access point still names is refused with its
//! reason, nothing sent.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::schedules;
use kcc_i18n::keys;

use super::schedules::Viewer;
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
        request::{Params, missing, shown_query, with_query},
        respond::Answer,
        submit::{Planned, rejected::Rejected},
    },
};

/// The removal, audited as `web.schedule_remove`: the operation that creates schedules.
const REMOVE: Operation = Operation::write(&schedules::DESCRIPTOR, "create", "web.schedule_remove");

/// The schedule a removal's query names.
///
/// # Errors
///
/// Answers 404 when the query names none.
fn named(query: Vec<(String, String)>) -> Result<String, Answer> {
    Some(Params::of(query).text("name").to_owned())
        .filter(|name| !name.is_empty())
        .ok_or_else(missing)
}

/// The removal of the schedule `name` on `router`.
fn removal<'name>(router: &str, name: &'name str) -> Removal<'name> {
    Removal::new(
        REMOVE,
        with_query(
            &format!("/ui/r/{router}/system/schedules/remove"),
            &[("name", name)],
        ),
        name,
        (
            keys::WEB_SYSTEM_SCHEDULES_REMOVE_TITLE,
            keys::WEB_SYSTEM_SCHEDULES_REMOVE_TEXT,
        ),
    )
}

/// `GET /ui/r/{router}/system/schedules/remove?name=`: asks for the schedule's name.
///
/// # Errors
///
/// Answers 404 for a request without a name, and what the kit answers when the router or
/// the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let name = named(query)?;
    removal(&router, &name).ask(&state, &user, &router).await
}

/// `POST /ui/r/{router}/system/schedules/remove?name=`: removes the schedule once its name
/// is typed back.
///
/// # Errors
///
/// Answers the dialog again (422) when the typed name does not match, 404 for a schedule the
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
    let name = named(query)?;
    let locale = user.locale();
    removal(&router, &name)
        .remove(
            (&state, &user, &router),
            &form,
            (
                async |ctx| {
                    let rows = schedules::read_schedules(ctx).await.map_err(|error| {
                        Rejected::from(plan_failure(Family::Changes, locale, &error))
                    })?;
                    Ok(rows
                        .iter()
                        .any(|row| row.name.as_deref() == Some(name.as_str())))
                },
                async |ctx| {
                    let operation = schedules::plan_remove(ctx, &name).await?;
                    let request = schedules::change_request(&operation)?;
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
