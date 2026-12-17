//! The changes of the permissions page: Set permission and Remove.
//!
//! The router must list the folder and the user with their exact spelling; a row is removed
//! once the user's name is typed back.

use core::slice;

use axum::{
    Form,
    extract::{Path, Query, State},
    response::Response,
};
use kcc_domain::{
    ChangeOp, Result as DomainResult,
    storage::{
        self,
        access::{self, AccessMode},
        path::FilePath,
    },
};
use kcc_i18n::{keys, locale::Locale};

use super::{access::mode_label, shared::value};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::{Resubmit, TypedNameForm},
        failure::plan_failure,
        family::Family,
        form::{Choice, FormDialog, Input},
        removal::Removal,
        request::{Params, missing, with_query},
        respond::Answer,
        submit::{Invalid, Planned, Submission, rejected::Rejected},
    },
};

/// Setting a permission row, audited as `web.storage_access_set`.
const SET: Operation =
    Operation::write(&storage::DESCRIPTOR, "access_set", "web.storage_access_set");

/// Removing a permission row, audited as `web.storage_access_remove`.
const REMOVE: Operation = Operation::write(
    &storage::DESCRIPTOR,
    "access_remove",
    "web.storage_access_remove",
);

/// The modes the dialog offers, each with the word the router uses.
const MODES: [AccessMode; 5] = [
    AccessMode::Read,
    AccessMode::ReadWrite,
    AccessMode::Write,
    AccessMode::Forbidden,
    AccessMode::Inherited,
];

/// The Set permission dialog, showing `directory`, `user` and `mode` as typed.
fn set_dialog(
    router: &str,
    locale: Locale,
    (directory, user, mode): (&str, &str, &str),
) -> FormDialog {
    let choices = MODES
        .iter()
        .filter_map(|found| {
            mode_label(found.word()).map(|key| Choice::word(locale, found.word(), key))
        })
        .collect();
    FormDialog::new(
        locale,
        keys::WEB_ACCESS_SET_TITLE,
        format!("/ui/r/{router}/system/storage/access/set"),
    )
    .ids("access")
    .submit(keys::WEB_ACCESS_SET)
    .refusing_at("directory")
    .with_input(Input::field(
        "directory",
        keys::WEB_ACCESS_DIRECTORY,
        directory.to_owned(),
    ))
    .with_input(Input::field("user", keys::WEB_ACCESS_USER, user.to_owned()))
    .with_input(
        Input::text("mode", keys::WEB_ACCESS_MODE)
            .select(choices)
            .value(mode.to_owned()),
    )
}

/// `GET /ui/r/{router}/system/storage/access/set`: the Set permission dialog.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn set_dialog_page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = SET.open(&state, &user, &router).await?;
    Ok(set_dialog(&router, action.locale(), ("", "", "read")).show())
}

/// `POST /ui/r/{router}/system/storage/access/set`: sets the row.
///
/// # Errors
///
/// Answers the dialog again (422) for a folder that is not a safe path, a mode that is not
/// one, a folder or user the router does not list, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn set(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = SET.open(&state, &user, &router).await?;
    let text = |name: &str| value(&pairs, name).unwrap_or_default().to_owned();
    let (directory, who, mode) = (text("directory"), text("user"), text("mode"));
    let dialog = set_dialog(&router, action.locale(), (&directory, &who, &mode));
    let again = Resubmit::new(
        format!("/ui/r/{router}/system/storage/access"),
        "#page-outcome",
    );
    Ok(Submission::new(action, &Params::default(), dialog, again)
        .submit(
            |_params| {
                let mut invalid = Vec::new();
                let path = FilePath::parse(&directory).ok();
                let chosen = AccessMode::parse(&mode);
                if path.is_none() {
                    invalid.push(("directory", keys::WEB_ACCESS_ERROR_DIRECTORY));
                }
                if who.is_empty() {
                    invalid.push(("user", keys::WEB_ACCESS_ERROR_USER));
                }
                if chosen.is_none() {
                    invalid.push(("mode", keys::WEB_ACCESS_ERROR_MODE));
                }
                match (path, chosen, invalid.is_empty()) {
                    (Some(found), Some(how), true) => Ok((found, how)),
                    _ => Err(Invalid::from(invalid)),
                }
            },
            async |(path, how), ctx| {
                let operation =
                    access::plan_access_set(ctx, &router, user.role(), (&path, &who), how).await?;
                planned(&operation)
            },
            async |_ctx| None,
        )
        .await)
}

/// The change `operation` as a protected one.
///
/// # Errors
///
/// Returns the domain error of a plan that cannot be converted.
fn planned(operation: &ChangeOp) -> DomainResult<Planned> {
    let request = storage::change_request(operation)?;
    Ok(Planned::of(
        slice::from_ref(operation),
        Change::Cli(request),
    ))
}

/// The row a removal's query names.
///
/// # Errors
///
/// Answers 404 when the query names no safe folder or no user.
fn named(query: &[(String, String)]) -> Result<(FilePath, String), Answer> {
    let directory = value(query, "directory")
        .and_then(|text| FilePath::parse(text).ok())
        .ok_or_else(missing)?;
    let user = value(query, "user")
        .filter(|text| !text.is_empty())
        .ok_or_else(missing)?;
    Ok((directory, user.to_owned()))
}

/// The removal of the row of `user` for `directory` on `router`.
fn removal<'user>(router: &str, directory: &FilePath, user: &'user str) -> Removal<'user> {
    Removal::new(
        REMOVE,
        with_query(
            &format!("/ui/r/{router}/system/storage/access/remove"),
            &[("directory", directory.as_str()), ("user", user)],
        ),
        user,
        (keys::WEB_ACCESS_REMOVE_TITLE, keys::WEB_ACCESS_REMOVE_TEXT),
    )
}

/// `GET /ui/r/{router}/system/storage/access/remove?directory=&user=`: asks for the user's
/// name.
///
/// # Errors
///
/// Answers 404 for a request without a safe folder and a user, and what the kit answers when
/// the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn remove_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let (directory, who) = named(&query)?;
    removal(&router, &directory, &who)
        .ask(&state, &user, &router)
        .await
}

/// `POST /ui/r/{router}/system/storage/access/remove?directory=&user=`: removes the row once
/// the user's name is typed back.
///
/// # Errors
///
/// Answers the dialog again (422) when the typed name does not match, 404 for a row the
/// router does not list, and what the kit answers when the router or the permission is
/// missing.
// NOT cancel-safe: dropped after the change is sent, the router may keep it without its read-back,
// audit entry or timer cleanup.
pub(crate) async fn remove(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
    Form(form): Form<TypedNameForm>,
) -> Result<Response, Answer> {
    let (directory, who) = named(&query)?;
    let locale = user.locale();
    removal(&router, &directory, &who)
        .remove(
            (&state, &user, &router),
            &form,
            (
                async |ctx| {
                    let rows = access::read_access(ctx).await.map_err(|error| {
                        Rejected::from(plan_failure(Family::Changes, locale, &error))
                    })?;
                    Ok(rows
                        .iter()
                        .any(|row| row.directory == directory.as_str() && row.user == who))
                },
                async |ctx| {
                    let operation =
                        access::plan_access_remove(ctx, &router, user.role(), (&directory, &who))
                            .await?;
                    planned(&operation)
                },
                async |_ctx| None,
            ),
        )
        .await
}
