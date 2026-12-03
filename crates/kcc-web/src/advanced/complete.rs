//! Command completion under the CLI console's line and the RCI console's path:
//! `POST /ui/r/{router}/explorer/complete` (route table: `Read`).
//!
//! The browser posts the line as typed (the path's words, on the RCI console). The
//! completer follows the command words the router lists and stops at the first argument
//! value, so a password or key typed in the console is never sent on, logged, audited or
//! kept; what comes back is escaped keyword, description and hint text, masked for a role
//! that may not reveal secrets, and a bounded number of suggestions. Nothing here is
//! audited, and nothing is run.

use core::fmt;

use askama::Template;
use axum::{
    Form,
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse as _, Response},
};
use kcc_app::{
    complete::{Completer, Completion, Refusal, Source, Target},
    permissions::Permission,
};
use kcc_i18n::keys;
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;

use super::lookup::{problem, unread};
use crate::{
    WebState,
    authz::CurrentUser,
    errors,
    page::{Localize as _, Shell},
    page_kit::{
        context::{self, fragment_shell},
        gate::allowed,
        secret::MASK,
    },
};

/// Seconds a client waits before asking again after a refusal for asking too often.
const RETRY_AFTER_SECONDS: &str = "5";

/// The posted line; it can carry a secret, so it has no `Debug` text of its own.
#[derive(Default, Deserialize)]
pub(crate) struct LineForm {
    /// The command line as typed so far; the RCI console posts its path, a line of
    /// command words, as `path`.
    #[serde(default, alias = "path")]
    line: SecretString,
}

impl fmt::Debug for LineForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LineForm").finish_non_exhaustive()
    }
}

/// One suggestion as the list shows it.
struct Choice {
    /// The keyword.
    keyword: String,
    /// Its one-line description; empty when there is none.
    description: String,
    /// The line the input holds once the suggestion is taken.
    line: String,
}

/// The completion list, hint and label of one answer.
#[derive(Template)]
#[template(path = "partials/console_complete.html")]
struct View {
    /// Locale carrier.
    shell: Shell,
    /// The suggestions.
    options: Vec<Choice>,
    /// The line Tab leaves, when it adds anything.
    tab: String,
    /// The router's syntax hint of the position.
    hint: String,
    /// Whether the catalog answered because the router could not.
    from_catalog: bool,
    /// Whether the list is partial: there are more completions than are listed.
    more: bool,
}

localized!(View);

impl View {
    /// The view of `found` for a user reading `shell`'s language.
    fn of(shell: Shell, found: &Completion) -> Self {
        Self {
            shell,
            tab: found.tab_line().unwrap_or_default(),
            hint: found.hint.clone(),
            from_catalog: found.source == Source::Catalog,
            more: found.more(),
            options: found
                .shown()
                .iter()
                .map(|item| Choice {
                    keyword: item.keyword.clone(),
                    description: item.description.clone(),
                    line: found.line_with(&item.keyword),
                })
                .collect(),
        }
    }

    /// The count the screen reader announces.
    fn count(&self) -> u32 {
        u32::try_from(self.options.len()).unwrap_or(u32::MAX)
    }
}

/// `POST /ui/r/{router}/explorer/complete`: what may follow the posted line.
///
/// Answers 422 for a line that cannot be completed (too long, a control character) and
/// 429 when the router was asked too often; both with no body, which the page ignores.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, it only reads, and sends command words only.
pub(crate) async fn complete(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
    Form(form): Form<LineForm>,
) -> Response {
    if Completer::check(form.line.expose_secret()).is_err() {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    }
    let target = match context::target(&state, &user, &router).await {
        Ok(found) => found,
        Err(refusal) => return refusal.status(),
    };
    let (_facts, router_ctx) = match target.context(&state).await {
        Ok(found) => found,
        Err(error) => return unread(user.locale(), problem(&error)),
    };
    let asked = state
        .advanced()
        .completer()
        .complete(
            Target::new(&router, &router_ctx.client, &router_ctx.catalog),
            form.line.expose_secret(),
        )
        .await;
    match asked {
        Ok(found) => {
            let shown = if allowed(&user, &router, &[Permission::RevealSecrets]) {
                found
            } else {
                found.redacted(MASK)
            };
            errors::render(&View::of(fragment_shell(user.locale()), &shown))
        }
        Err(Refusal::Limited) => (
            StatusCode::TOO_MANY_REQUESTS,
            [(
                header::RETRY_AFTER,
                HeaderValue::from_static(RETRY_AFTER_SECONDS),
            )],
        )
            .into_response(),
        Err(Refusal::TooLong | Refusal::Control | _) => {
            StatusCode::UNPROCESSABLE_ENTITY.into_response()
        }
    }
}
