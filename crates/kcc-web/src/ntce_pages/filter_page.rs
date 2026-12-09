//! `GET /ui/r/{router}/filter/applications`: the application filter page.

use askama::Template;
use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::ntce;
use kcc_i18n::keys;

use super::region_filter::FilterRegion;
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
#[template(path = "pages/ntce_filter.html")]
struct FilterPage {
    /// Page shell.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// The network pages' tab bar.
    tabs: Tabs,
    /// Whether the router's catalog has no `ntce` commands.
    unavailable: bool,
    /// Why the router could not be read.
    problem: Option<ReadProblem>,
    /// The region, when the router answered.
    region: Option<FilterRegion>,
}

localized!(FilterPage);

/// `GET /ui/r/{router}/filter/applications`: the profiles and their assignments.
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
        .shell(&state, Tab::AppFilter.section(), Some(&router))
        .await;
    let target = match context::target(&state, &user, &router).await {
        Ok(found) => found,
        Err(refusal) => return refusal.page(shell),
    };
    let mut page = FilterPage {
        shell,
        router: router.clone(),
        tabs: Tabs::new(&router, Tab::AppFilter),
        unavailable: false,
        problem: None,
        region: None,
    };
    match target.context(&state).await {
        Ok((facts, _domain)) if facts.catalog().lookup("ntce filter profile").is_none() => {
            page.unavailable = true;
        }
        Ok((facts, domain)) => {
            let controls = Controls::new(user.role(), &router)
                .with_operations(ntce::DESCRIPTOR.write_ops, Some(facts.catalog()));
            match FilterRegion::read(&domain, (user.locale(), &router), &controls).await {
                Ok(region) => page.region = Some(region),
                Err(error) => {
                    tracing::warn!(%error, "application filter page: router read failed");
                    page.problem = Some(domain_problem(&error));
                }
            }
        }
        Err(error) => page.problem = Some(error.problem(Family::Changes)),
    }
    errors::render(&page)
}
