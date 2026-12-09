//! `GET /ui/r/{router}/qos`: the `IntelliQoS` page.

use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::ntce;
use kcc_i18n::keys;

use super::region_qos::QosRegion;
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
        request::Params,
    },
};

/// The page.
#[derive(Template)]
#[template(path = "pages/ntce_qos.html")]
struct QosPage {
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
    region: Option<QosRegion>,
}

localized!(QosPage);

/// `GET /ui/r/{router}/qos[?offset=]`: `IntelliQoS`, the analyser's switches, the upstream limits
/// and one page of the traffic monitor.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    let shell = Caller::new(&headers, &current, &user)
        .shell(&state, Tab::Qos.section(), Some(&router))
        .await;
    let target = match context::target(&state, &user, &router).await {
        Ok(found) => found,
        Err(refusal) => return refusal.page(shell),
    };
    let locale = user.locale();
    let mut page = QosPage {
        shell,
        router: router.clone(),
        tabs: Tabs::new(&router, Tab::Qos),
        unavailable: false,
        problem: None,
        region: None,
    };
    match target.context(&state).await {
        Ok((facts, _domain)) if facts.catalog().lookup("ntce qos enable").is_none() => {
            page.unavailable = true;
        }
        Ok((facts, domain)) => {
            let controls = Controls::new(user.role(), &router)
                .with_operations(ntce::DESCRIPTOR.write_ops, Some(facts.catalog()));
            let offset = Params::new(query, Vec::new())
                .text("offset")
                .parse()
                .unwrap_or(0);
            match QosRegion::read(&domain, (locale, &router), &controls, offset).await {
                Ok(region) => page.region = Some(region),
                Err(error) => {
                    tracing::warn!(%error, "IntelliQoS page: router read failed");
                    page.problem = Some(domain_problem(&error));
                }
            }
        }
        Err(error) => page.problem = Some(error.problem(Family::Changes)),
    }
    errors::render(&page)
}
