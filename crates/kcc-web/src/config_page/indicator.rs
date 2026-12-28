//! `GET /ui/r/{router}/config/state`: what the header of a router's page says about saving.

use askama::Template;
use axum::{
    extract::{Path, State},
    response::Response,
};
use kcc_app::saved_state::SavedState;
use kcc_i18n::keys;

use super::status::{last_change, saved_state};
use crate::{
    WebState,
    authz::CurrentUser,
    errors,
    page::{Localize as _, Shell},
    page_kit::context::{self, Target, fragment_shell},
};

/// The indicator: a link to the page where Save is.
#[derive(Template)]
#[template(path = "partials/config_indicator.html")]
struct Indicator {
    /// Locale carrier.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// What the comparison found.
    saved: SavedState,
}

localized!(Indicator);

impl Indicator {
    /// Whether the router runs unsaved changes.
    const fn unsaved(&self) -> bool {
        matches!(self.saved, SavedState::Unsaved)
    }

    /// Whether the configurations are proven the same.
    const fn saved(&self) -> bool {
        matches!(self.saved, SavedState::Saved)
    }
}

/// `GET /ui/r/{router}/config/state`: the header indicator of the router.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn header(
    State(state): State<WebState>,
    Path(router): Path<String>,
    user: CurrentUser,
) -> Response {
    let shell = fragment_shell(user.locale());
    let target = match context::target(&state, &user, &router).await {
        Ok(found) => found,
        Err(refusal) => return refusal.page(shell),
    };
    let saved = read(&state, target).await;
    errors::render(&Indicator {
        shell,
        router,
        saved,
    })
}

/// The saved state of `target`; unknown when the router cannot be asked.
// NOT cancel-safe: as `header`.
async fn read(state: &WebState, target: Target<'_>) -> SavedState {
    let Ok((_facts, domain)) = target.context(state).await else {
        return SavedState::Unknown;
    };
    match last_change(&domain).await {
        Ok(found) => saved_state(target, &domain, &found).await,
        Err(_problem) => SavedState::Unknown,
    }
}
