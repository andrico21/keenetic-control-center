//! The text of one file at `/ui/r/{router}/system/storage/files/view?path=`.
//!
//! Showing a file needs `Write`, since a file can hold anything, and each view is audited as
//! `web.storage_view`. The text is the domain's: secrets of configuration text replaced, cut at
//! a bound. It is never logged.

use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    storage::{files, path::FilePath},
};
use kcc_i18n::keys;

use super::{
    files::address,
    shared::{refused, unread, value},
    tabs::{Tab, TabBar},
};
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    nav::Section,
    page::{Localize as _, Shell},
    page_kit::{
        action::Operation, context::Caller, failure::plan_failure, family::Family,
        read_failure::domain_problem, request::missing, respond::Answer,
    },
};

/// Showing a file, audited as `web.storage_view`.
const VIEW: Operation =
    Operation::planned("more", (Permission::Write, Risk::Read), "web.storage_view");

/// The page.
#[derive(Template)]
#[template(path = "pages/system_file_view.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// The system tabs.
    tabs: TabBar,
    /// Router profile id.
    router: String,
    /// The file.
    path: String,
    /// Where its folder's listing is.
    back: String,
    /// The text.
    text: String,
    /// Whether the file is longer than the text.
    truncated: bool,
}

localized!(Page);

/// `GET /ui/r/{router}/system/storage/files/view?path=`: the text of a file.
///
/// # Errors
///
/// Answers 404 for a request without a safe path or a file the router does not list, and
/// what the kit answers when the router or the permission is missing.
// NOT cancel-safe: it only reads, but a refused or failed open queues an audit entry that may be
// written after the future is dropped.
pub(crate) async fn view(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
    Query(pairs): Query<Vec<(String, String)>>,
) -> Result<Response, Answer> {
    let path = value(&pairs, "path")
        .and_then(|text| FilePath::parse(text).ok())
        .ok_or_else(missing)?;
    let action = VIEW.open(&state, &user, &router).await?;
    let domain = action.context().await?;
    let locale = action.locale();
    match files::read_file(&domain, &router, user.role(), &path).await {
        Ok(shown) => {
            let shell = Caller::new(&headers, &current, &user)
                .shell(&state, Section::System, Some(&router))
                .await;
            let back = address(&router, path.parent().as_ref());
            drop(action);
            Ok(errors::render(&Page {
                shell,
                tabs: TabBar::new(router.clone(), Tab::Storage),
                router,
                path: path.to_string(),
                back,
                text: shown.text,
                truncated: shown.truncated,
            })
            .into_response())
        }
        Err(DomainError::ItemAbsent | DomainError::InvalidFilePath) => {
            action.abandon("not_found").await;
            Err(missing())
        }
        Err(error @ (DomainError::FileKindMismatch | DomainError::FileTooLarge)) => {
            let failure = plan_failure(Family::Changes, locale, &error);
            action.abandon(failure.audit()).await;
            Err(refused(&failure, locale).into())
        }
        Err(error) => {
            tracing::warn!(%error, "router file could not be read");
            Err(unread(action, &domain_problem(&error)).await)
        }
    }
}
