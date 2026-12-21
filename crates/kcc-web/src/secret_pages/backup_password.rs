//! The configuration backup password: 8 to 64 characters, checked by the browser and again here
//! before anything is sent, set only while none is, and its removal.
//!
//! The router reports only whether a password is set, so the dialog never holds one and the
//! write is read back as that marker.

use axum::{
    Form,
    extract::{Path, State},
    response::Response,
};
use kcc_domain::system::{self, backup};
use kcc_i18n::{keys, locale::Locale};

use super::{
    dialog::{Length, SecretDialog, entry},
    reply::{Secret, typed, unchanged},
};
use crate::{
    WebState,
    authz::CurrentUser,
    page_kit::{
        action::Operation,
        change::Change,
        confirm::Resubmit,
        request::Params,
        respond::Answer,
        submit::{Formless, Planned, Submission},
    },
    system_security,
};

/// Setting or clearing the backup password, audited as `web.system_backup_password`.
const PASSWORD: Operation = Operation::write(
    &system::DESCRIPTOR,
    "backup_password",
    "web.system_backup_password",
);

/// A backup password: the domain's bounds, checked by the browser and again here.
const LENGTH: Length = Length::new(
    backup::MIN_PASSWORD_CHARS,
    backup::MAX_PASSWORD_CHARS,
    keys::WEB_SECRET_BACKUP_RULE,
);

/// The address of the set form.
fn route(router: &str) -> String {
    format!("/ui/r/{router}/system/security/backup/password")
}

/// The dialog on `router`.
fn dialog(router: &str, locale: Locale) -> SecretDialog {
    SecretDialog::new(
        locale,
        (keys::WEB_SECRET_BACKUP_TITLE, ""),
        route(router),
        (keys::WEB_SECRET_NEW_PASSWORD, keys::WEB_SECRET_BACKUP_HELP),
    )
    .intro(keys::WEB_SECRET_BACKUP_INTRO)
    .bounded(LENGTH)
}

/// `GET /ui/r/{router}/system/security/backup/password`: the dialog; it never holds the stored
/// password.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing.
// NOT cancel-safe: a refused or failed open queues an audit entry that may be written after the
// future is dropped; otherwise it only reads.
pub(crate) async fn password_dialog(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Result<Response, Answer> {
    let action = PASSWORD.open(&state, &user, &router).await?;
    Ok(dialog(&router, action.locale()).show())
}

/// `POST /ui/r/{router}/system/security/backup/password`: sets the password typed twice.
///
/// A wrong length or a mismatch comes back into the dialog before anything is sent, and a
/// router that holds a password refuses the second one.
///
/// # Errors
///
/// Answers the dialog with its error (422), and what the kit answers when the router or the
/// permission is missing.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn password(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Form(mut form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = PASSWORD.open(&state, &user, &router).await?;
    let locale = action.locale();
    let Some(typed) = typed(entry(&mut form)) else {
        return Ok(unchanged(action).await);
    };
    let checked = typed.and_then(|secret| LENGTH.checked(secret));
    let shown = Secret::new(
        dialog(&router, locale),
        keys::WEB_SYSTEM_SECURITY_BACKUP_PASSWORD,
    );
    let params = Params::default();
    let resubmit = Resubmit::new(route(&router), "#page-outcome");
    Ok(Submission::new(action, &params, shown, resubmit)
        .submit(
            |_params| checked,
            async |secret, ctx| {
                let operation = backup::plan_password(ctx, secret).await?;
                let request = backup::request(&operation)?;
                Ok(Planned::of(&[operation], Change::Cli(request)))
            },
            async |ctx| system_security::refreshed(ctx, &router, &user).await,
        )
        .await)
}

/// `POST /ui/r/{router}/system/security/backup/password/clear`: clears the backup password.
///
/// # Errors
///
/// Answers what the kit answers when the router or the permission is missing, or when no
/// password is set.
// NOT cancel-safe: dropped after `submit` sends the change, the router may keep it without its
// read-back, audit entry or timer cleanup.
pub(crate) async fn clear(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let action = PASSWORD.open(&state, &user, &router).await?;
    let resubmit = Resubmit::new(format!("{}/clear", route(&router)), "#page-outcome");
    Ok(
        Submission::new(action, &Params::of(form), Formless, resubmit)
            .submit(
                |_params| Ok(()),
                async |(), ctx| {
                    let operation = backup::plan_password_clear(ctx).await?;
                    let request = backup::request(&operation)?;
                    Ok(Planned::of(&[operation], Change::Cli(request)))
                },
                async |ctx| system_security::refreshed(ctx, &router, &user).await,
            )
            .await,
    )
}
