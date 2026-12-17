//! The changes of the files page: New folder, Remove folder, Erase and Copy.
//!
//! Every path is parsed before anything is read from the router, and the router's own
//! listing must show what the change names with its exact spelling. Erase and Copy are
//! destructive: they need `Destructive` and the router name typed into the kit's
//! confirmation. A folder is removed only when it is empty, once its name is typed back.

use axum::{
    Form,
    extract::{Path, Query, RawQuery, State},
    response::Response,
};
use kcc_catalog::Risk;
use kcc_domain::{
    ChangeOp, DomainError, Result as DomainResult,
    storage::{self, file_plan, files, path::FilePath},
};
use kcc_i18n::{keys, locale::Locale};

use super::shared::{merged, value};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::{Resubmit, TypedNameForm},
        failure::plan_failure,
        family::Family,
        form::{FormDialog, Input},
        removal::Removal,
        request::{Params, missing, with_query},
        respond::Answer,
        submit::{Formless, Invalid, Planned, Submission, rejected::Rejected},
    },
};

/// Making a folder, audited as `web.storage_mkdir`.
const MKDIR: Operation = Operation::write(&storage::DESCRIPTOR, "mkdir", "web.storage_mkdir");

/// Removing an empty folder, audited as `web.storage_rmdir`.
const RMDIR: Operation = Operation::write(&storage::DESCRIPTOR, "rmdir", "web.storage_rmdir");

/// Erasing a file, audited as `web.storage_erase`.
const ERASE: Operation = Operation::write(&storage::DESCRIPTOR, "erase", "web.storage_erase");

/// Copying a file, audited as `web.storage_copy`.
const COPY: Operation = Operation::write(&storage::DESCRIPTOR, "copy", "web.storage_copy");

/// The address of the action `slug` of the files page on `router`.
fn route(router: &str, slug: &str) -> String {
    format!("/ui/r/{router}/system/storage/files/{slug}")
}

/// The path a request names in `field`.
///
/// # Errors
///
/// Answers 404 when the request names none, or one that is not a safe path.
fn named(pairs: &[(String, String)], field: &str) -> Result<FilePath, Answer> {
    value(pairs, field)
        .and_then(|text| FilePath::parse(text).ok())
        .ok_or_else(missing)
}

/// The change `operation` as a protected one.
///
/// # Errors
///
/// Returns the domain error of a plan that cannot be converted.
fn planned(operation: ChangeOp) -> DomainResult<Planned> {
    let request = storage::change_request(&operation)?;
    Ok(Planned::of(&[operation], Change::Cli(request)))
}

/// The New folder dialog for `directory`, showing `name` as typed.
fn mkdir_dialog(router: &str, locale: Locale, (directory, name): (&FilePath, &str)) -> FormDialog {
    FormDialog::new(
        locale,
        keys::WEB_FILES_NEW_FOLDER,
        with_query(&route(router, "mkdir"), &[("dir", directory.as_str())]),
    )
    .ids("folder")
    .submit(keys::WEB_FILES_NEW_FOLDER)
    .refusing_at("name")
    .with_input(
        Input::field("name", keys::WEB_FILES_FOLDER_NAME, name.to_owned())
            .help(keys::WEB_FILES_NAME_HELP),
    )
}

/// `GET /ui/r/{router}/system/storage/files/mkdir?dir=`: the New folder dialog.
///
/// # Errors
///
/// Answers 404 for a request without a safe directory, and what the kit answers when the
/// router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn mkdir_dialog_page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let directory = named(&query, "dir")?;
    let action = MKDIR.open(&state, &user, &router).await?;
    Ok(mkdir_dialog(&router, action.locale(), (&directory, "")).show())
}

/// `POST /ui/r/{router}/system/storage/files/mkdir?dir=`: makes the folder `name` in `dir`.
///
/// # Errors
///
/// Answers the dialog again (422) for a name that is not one safe name or is listed already,
/// and what the kit answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn mkdir(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let directory = named(&query, "dir")?;
    let action = MKDIR.open(&state, &user, &router).await?;
    let typed = value(&form, "name").unwrap_or_default().to_owned();
    let dialog = mkdir_dialog(&router, action.locale(), (&directory, &typed));
    let again = Resubmit::new(
        with_query(&route(&router, "mkdir"), &[("dir", directory.as_str())]),
        "#page-outcome",
    );
    Ok(Submission::new(action, &Params::default(), dialog, again)
        .submit(
            |_params| {
                directory
                    .child(&typed)
                    .map_err(|_error| Invalid::at("name", keys::WEB_FILES_ERROR_NAME))
            },
            async |path, ctx| {
                planned(file_plan::plan_mkdir(ctx, &router, user.role(), &path).await?)
            },
            async |_ctx| None,
        )
        .await)
}

/// The removal of the folder `path`, which is a row of `directory`.
fn removal<'name>(
    router: &str,
    (path, directory): (&FilePath, &FilePath),
    name: &'name str,
) -> Removal<'name> {
    Removal::new(
        RMDIR,
        with_query(
            &route(router, "rmdir"),
            &[("path", path.as_str()), ("dir", directory.as_str())],
        ),
        name,
        (keys::WEB_FILES_REMOVE_TITLE, keys::WEB_FILES_REMOVE_TEXT),
    )
}

/// `GET /ui/r/{router}/system/storage/files/rmdir?path=&dir=`: asks for the folder's name.
///
/// # Errors
///
/// Answers 404 for a request without safe paths, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn rmdir_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let (path, directory) = (named(&query, "path")?, named(&query, "dir")?);
    removal(&router, (&path, &directory), path.name())
        .ask(&state, &user, &router)
        .await
}

/// `POST /ui/r/{router}/system/storage/files/rmdir?path=&dir=`: removes the empty folder
/// once its name is typed back.
///
/// # Errors
///
/// Answers the dialog again (422) when the typed name does not match, 404 for a folder the
/// router does not list, and what the kit answers when the router or the permission is
/// missing.
// NOT cancel-safe: dropped after the change is sent, the router may keep it without its read-back,
// audit entry or timer cleanup.
pub(crate) async fn rmdir(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
    Form(form): Form<TypedNameForm>,
) -> Result<Response, Answer> {
    let (path, directory) = (named(&query, "path")?, named(&query, "dir")?);
    let locale = user.locale();
    removal(&router, (&path, &directory), path.name())
        .remove(
            (&state, &user, &router),
            &form,
            (
                async |ctx| {
                    files::lists(ctx, &path).await.map_err(|error| {
                        if matches!(error, DomainError::InvalidFilePath) {
                            Rejected::Missing
                        } else {
                            Rejected::from(plan_failure(Family::Changes, locale, &error))
                        }
                    })
                },
                async |ctx| {
                    planned(
                        file_plan::plan_remove_directory(ctx, &router, user.role(), &path).await?,
                    )
                },
                async |_ctx| None,
            ),
        )
        .await
}

/// `POST /ui/r/{router}/system/storage/files/erase?path=&dir=`: erases a file once the
/// router name was typed.
///
/// # Errors
///
/// Answers 404 for a request without a safe path, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: dropped after the change is sent, the router may keep it without its read-back,
// audit entry or timer cleanup.
pub(crate) async fn erase(
    State(state): State<WebState>,
    Path(router): Path<String>,
    RawQuery(query): RawQuery,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let pairs = merged(query.as_deref(), form);
    let (path, directory) = (named(&pairs, "path")?, named(&pairs, "dir")?);
    let action = ERASE.open(&state, &user, &router).await?;
    let again = Resubmit::new(
        with_query(
            &route(&router, "erase"),
            &[("path", path.as_str()), ("dir", directory.as_str())],
        ),
        "#page-outcome",
    );
    Ok(Submission::new(action, &Params::of(pairs), Formless, again)
        .confirming(Risk::Destructive)
        .submit(
            |_params| Ok(()),
            async |(), ctx| {
                planned(file_plan::plan_erase(ctx, &router, user.role(), &path, true).await?)
            },
            async |_ctx| None,
        )
        .await)
}

/// The Copy dialog for `path`, showing `destination` as typed.
fn copy_dialog(
    router: &str,
    locale: Locale,
    (path, directory): (&FilePath, &FilePath),
    destination: &str,
) -> FormDialog {
    FormDialog::new(
        locale,
        keys::WEB_FILES_COPY_TITLE,
        with_query(
            &route(router, "copy"),
            &[("path", path.as_str()), ("dir", directory.as_str())],
        ),
    )
    .ids("copy")
    .submit(keys::WEB_FILES_COPY)
    .refusing_at("destination")
    .with_input(
        Input::field(
            "destination",
            keys::WEB_FILES_DESTINATION,
            destination.to_owned(),
        )
        .help(keys::WEB_FILES_DESTINATION_HELP),
    )
}

/// `GET /ui/r/{router}/system/storage/files/copy?path=&dir=`: the Copy dialog.
///
/// # Errors
///
/// Answers 404 for a request without safe paths, and what the kit answers when the router
/// or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn copy_dialog_page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let (path, directory) = (named(&query, "path")?, named(&query, "dir")?);
    let action = COPY.open(&state, &user, &router).await?;
    let start = format!("{directory}/");
    Ok(copy_dialog(&router, action.locale(), (&path, &directory), &start).show())
}

/// `POST /ui/r/{router}/system/storage/files/copy?path=&dir=`: copies the file to the
/// `destination` typed, once the router name was typed too.
///
/// # Errors
///
/// Answers the dialog again (422) for a destination that is not a safe path, 404 for a
/// request without safe paths, and what the kit answers when the router or the permission is
/// missing.
// NOT cancel-safe: dropped after the change is sent, the router may keep it without its read-back,
// audit entry or timer cleanup.
pub(crate) async fn copy(
    State(state): State<WebState>,
    Path(router): Path<String>,
    RawQuery(query): RawQuery,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let pairs = merged(query.as_deref(), form);
    let (path, directory) = (named(&pairs, "path")?, named(&pairs, "dir")?);
    let typed = value(&pairs, "destination").unwrap_or_default().to_owned();
    let action = COPY.open(&state, &user, &router).await?;
    let dialog = copy_dialog(&router, action.locale(), (&path, &directory), &typed);
    let again = Resubmit::new(
        with_query(
            &route(&router, "copy"),
            &[
                ("path", path.as_str()),
                ("dir", directory.as_str()),
                ("destination", &typed),
            ],
        ),
        "#page-outcome",
    );
    Ok(Submission::new(action, &Params::of(pairs), dialog, again)
        .confirming(Risk::Destructive)
        .submit(
            |_params| {
                FilePath::parse(&typed)
                    .map_err(|_error| Invalid::at("destination", keys::WEB_FILES_ERROR_DESTINATION))
            },
            async |destination, ctx| {
                planned(
                    file_plan::plan_copy(ctx, &router, user.role(), (&path, &destination), true)
                        .await?,
                )
            },
            async |_ctx| None,
        )
        .await)
}
