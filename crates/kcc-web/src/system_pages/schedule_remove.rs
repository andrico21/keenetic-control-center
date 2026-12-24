//! Removing a schedule: the schedules table opens a confirmation that asks for the schedule's
//! name typed back, then removes that one schedule through the change workflow and reads the
//! table back.
//!
//! A schedule the router does not list is 404, and so is a confirmation that names another
//! schedule; a schedule a client, rule or access point still names is refused with its
//! reason, nothing sent.
//!
//! One timed action of a schedule is removed the same way, named by its schedule, kind, time
//! and days as the router lists them.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::schedules::{self, rows::ActionRow};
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

/// Removing an action, audited as `web.schedule_action_remove`: the operation that adds it.
const REMOVE_ACTION: Operation = Operation::write(
    &schedules::DESCRIPTOR,
    "action",
    "web.schedule_action_remove",
);

/// The action a removal's query names, and its address parts.
///
/// # Errors
///
/// Answers 404 for a query that does not name one action.
fn named_action(query: Vec<(String, String)>) -> Result<ActionRow, Answer> {
    let params = Params::of(query);
    let text = |name: &str| Some(params.text(name).to_owned()).filter(|value| !value.is_empty());
    let row = || {
        Some(ActionRow::new(
            text("name")?,
            text("action")?,
            (text("minute")?, text("hour")?, text("days")?),
        ))
    };
    row().ok_or_else(missing)
}

/// The removal of the action `row` on `router`; the schedule's name is typed back.
fn action_removal<'row>(router: &str, row: &'row ActionRow) -> Removal<'row> {
    Removal::new(
        REMOVE_ACTION,
        with_query(
            &format!("/ui/r/{router}/system/schedules/action/remove"),
            &[
                ("name", row.schedule.as_str()),
                ("action", row.action.as_str()),
                ("minute", row.minute.as_str()),
                ("hour", row.hour.as_str()),
                ("days", row.days.as_str()),
            ],
        ),
        &row.schedule,
        (
            keys::WEB_SYSTEM_SCHEDULES_ACTION_REMOVE_TITLE,
            keys::WEB_SYSTEM_SCHEDULES_ACTION_REMOVE_TEXT,
        ),
    )
}

/// `GET /ui/r/{router}/system/schedules/action/remove`: asks for the schedule's name.
///
/// # Errors
///
/// As [`dialog`].
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn action_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let row = named_action(query)?;
    action_removal(&router, &row)
        .ask(&state, &user, &router)
        .await
}

/// `POST /ui/r/{router}/system/schedules/action/remove`: removes the action once its
/// schedule's name is typed back.
///
/// # Errors
///
/// As [`remove`]; 404 for an action the router does not list.
// NOT cancel-safe: dropped after the change is sent, the router may keep it without its read-back,
// audit entry or timer cleanup.
pub(crate) async fn remove_action(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    user: CurrentUser,
    Form(form): Form<TypedNameForm>,
) -> Result<Response, Answer> {
    let row = named_action(query)?;
    let locale = user.locale();
    let time = row.time().ok_or_else(missing)?;
    action_removal(&router, &row)
        .remove(
            (&state, &user, &router),
            &form,
            (
                async |ctx| {
                    let rows = schedules::rows::read_actions(ctx).await.map_err(|error| {
                        Rejected::from(plan_failure(Family::Changes, locale, &error))
                    })?;
                    Ok(rows.contains(&row))
                },
                async |ctx| {
                    let operation =
                        schedules::plan_remove_action(ctx, &row.schedule, &time).await?;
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
