//! `GET /ui/r/{router}/apps`: the applications page.

use askama::Template;
use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::applications;
use kcc_i18n::keys;

use super::region::AppsRegion;
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    net_pages::{Tab, Tabs},
    page::{Localize as _, Shell},
    page_kit::{
        context::{self, Caller},
        family::Family,
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
    },
};

/// The page.
#[derive(Template)]
#[template(path = "pages/apps.html")]
struct AppsPage {
    /// Page shell.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// The network pages' tab bar.
    tabs: Tabs,
    /// Why the router could not be read.
    problem: Option<ReadProblem>,
    /// The region, when the router answered.
    region: Option<AppsRegion>,
}

localized!(AppsPage);

/// `GET /ui/r/{router}/apps`: the applications the router has and their settings.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    let shell = Caller::new(&headers, &current, &user)
        .shell(&state, Tab::Apps.section(), Some(&router))
        .await;
    let target = match context::target(&state, &user, &router).await {
        Ok(found) => found,
        Err(refusal) => return refusal.page(shell),
    };
    let locale = user.locale();
    let mut page = AppsPage {
        shell,
        router: router.clone(),
        tabs: Tabs::new(&router, Tab::Apps),
        problem: None,
        region: None,
    };
    match target.context(&state).await {
        Ok((facts, domain)) => {
            let controls = Controls::new(user.role(), &router)
                .with_operations(applications::DESCRIPTOR.write_ops, Some(facts.catalog()));
            match AppsRegion::read(&domain, (locale, &router), &controls).await {
                Ok(region) => page.region = Some(region),
                Err(error) => {
                    tracing::warn!(%error, "applications page: router read failed");
                    page.problem = Some(domain_problem(&error));
                }
            }
        }
        Err(error) => page.problem = Some(error.problem(Family::Changes)),
    }
    errors::render(&page)
}
