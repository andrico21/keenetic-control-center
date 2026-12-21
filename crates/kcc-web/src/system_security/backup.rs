//! The backup panel's actions: the image written to user storage, and the discard and the
//! confirmed application of a restored configuration.
//!
//! The image needs a backup password and a new file name on user storage; both are checked by
//! the storage domain's planner before anything is sent. The discard is a destructive change
//! the kit confirms; the commit restarts the router, so the kit asks for the router name and
//! the system domain checks it again. Afterwards the router's state is unknown, so the page
//! reads nothing back after a commit.

use axum::{
    Form,
    extract::{Path, State},
    response::Response,
};
use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainDescriptor,
    storage::{backup_image, path::FilePath},
    system::{self, backup},
};
use kcc_i18n::{keys, locale::Locale};

use super::refreshed;
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        change::{Applied, Change},
        confirm::Resubmit,
        form::{FormDialog, Input},
        request::Params,
        respond::Answer,
        submit::{Formless, Invalid, Planned, Submission},
    },
};

/// The system domain's descriptor.
const SYSTEM: &DomainDescriptor = &system::DESCRIPTOR;

/// Writing the backup image, audited as `web.system_backup_image`.
const IMAGE: Operation = Operation::write(SYSTEM, "backup_image", "web.system_backup_image");

/// Discarding a restored configuration, audited as `web.system_backup_reset`.
const DISCARD: Operation = Operation::write(SYSTEM, "backup_reset", "web.system_backup_reset");

/// Applying a restored configuration, audited as `web.system_backup_commit`.
const COMMIT: Operation = Operation::write(SYSTEM, "backup_commit", "web.system_backup_commit");

/// The address the image form posts to.
fn image_route(router: &str) -> String {
    format!("/ui/r/{router}/system/security/backup/image")
}

/// The image dialog holding the typed `path`.
fn image_form(router: &str, locale: Locale, path: &str) -> FormDialog {
    FormDialog::new(
        locale,
        keys::WEB_SYSTEM_SECURITY_IMAGE_TITLE,
        image_route(router),
    )
    .intro(keys::WEB_SYSTEM_SECURITY_IMAGE_INTRO)
    .refusing_in_dialog()
    .with_input(
        Input::new(
            "path",
            keys::WEB_SYSTEM_SECURITY_IMAGE_PATH,
            path.to_owned(),
        )
        .help(keys::WEB_SYSTEM_SECURITY_IMAGE_HELP),
    )
}

/// `GET /ui/r/{router}/system/security/backup/image`: the dialog naming the new file.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn image_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = IMAGE.open(&state, &user, &router).await?;
    Ok(image_form(&router, action.locale(), "").show())
}

/// `POST /ui/r/{router}/system/security/backup/image`: writes the backup image to the new
/// file; a missing password, a system path and a listed name are refused before anything is
/// sent.
///
/// # Errors
///
/// Answers the dialog with its field error (422) for a path that is not one, and what the kit
/// answers when the router or the permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn image(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let params = Params::of(form);
    let action = IMAGE.open(&state, &user, &router).await?;
    let dialog = image_form(&router, action.locale(), params.text("path"));
    let resubmit = Resubmit::new(image_route(&router), "#page-outcome");
    Ok(Submission::new(action, &params, dialog, resubmit)
        .submit(
            |typed| {
                FilePath::parse(typed.text("path").trim())
                    .map_err(|_error| Invalid::at("path", keys::WEB_FILES_ERROR_DESTINATION))
            },
            async |destination, domain| {
                let operation =
                    backup_image::plan(domain, &router, user.role(), &destination).await?;
                let request = backup_image::change_request(&operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |domain| refreshed(domain, &router, &user).await,
        )
        .await)
}

/// `POST /ui/r/{router}/system/security/backup/discard`: discards the restored
/// configuration after the kit's confirmation.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing, or when nothing
/// is restored.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn discard(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = DISCARD.open(&state, &user, &router).await?;
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/system/security/backup/discard"),
        "#page-outcome",
    );
    Ok(
        Submission::new(action, &Params::of(form), Formless, resubmit)
            .submit(
                |_params| Ok(()),
                async |(), domain| {
                    let operation = backup::plan_reset(domain).await?;
                    let request = backup::request(&operation)?;
                    Ok(Planned::of(&[operation], Change::Cli(request)))
                },
                async |domain| refreshed(domain, &router, &user).await,
            )
            .await,
    )
}

/// `POST /ui/r/{router}/system/security/backup/commit`: asks for the router name, then
/// applies the restored configuration: the router restarts.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing, or when nothing
/// is restored.
// NOT cancel-safe: the commit may be sent before the future is dropped, leaving it unaudited.
pub(crate) async fn commit(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = COMMIT.open(&state, &user, &router).await?;
    let resubmit = Resubmit::new(
        format!("/ui/r/{router}/system/security/backup/commit"),
        "#page-outcome",
    );
    let params = Params::of(form);
    let typed = params.confirmation().name().unwrap_or_default().to_owned();
    let named = router.clone();
    Ok(Submission::new(action, &params, Formless, resubmit)
        .submit(
            |_params| Ok(()),
            async |(), _ctx| {
                Ok(Planned::described(move |changes, context| {
                    Box::pin(async move {
                        backup::commit(changes, context, &named, &typed)
                            .await
                            .map(|result| Applied::Terminal(result.responses))
                            .map_err(WorkflowError::from)
                    })
                }))
            },
            async |_ctx| None,
        )
        .await)
}
