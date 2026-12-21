//! The three telephony pages: the phone station, the phone lines and the call history.

use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::nvox;
use kcc_i18n::{bundle::MessageKey, keys};

use super::{history::HistoryRegion, region::Region};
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
#[template(path = "pages/phone.html")]
struct PhonePage {
    /// Page shell.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// The network pages' tab bar.
    tabs: Tabs,
    /// The page's heading.
    title: MessageKey,
    /// The sentence under it.
    text: MessageKey,
    /// Whether the router's catalog has no `nvox` commands.
    unavailable: bool,
    /// Why the router could not be read.
    problem: Option<ReadProblem>,
    /// The options region, on the station and lines pages.
    region: Option<Region>,
    /// The tables region, on the history page.
    history: Option<HistoryRegion>,
}

localized!(PhonePage);

/// The heading and sentence of `tab`.
const fn words(tab: Tab) -> (MessageKey, MessageKey) {
    match tab {
        Tab::PhoneLines => (keys::WEB_NVOX_LINES_TITLE, keys::WEB_NVOX_LINES_TEXT),
        Tab::PhoneHistory => (keys::WEB_NVOX_HISTORY_TITLE, keys::WEB_NVOX_HISTORY_TEXT),
        Tab::Phone
        | Tab::Interfaces
        | Tab::Internet
        | Tab::Wifi
        | Tab::WifiAcl
        | Tab::Mesh
        | Tab::Qos
        | Tab::AppFilter
        | Tab::KeywordFilter
        | Tab::Apps => (keys::WEB_NVOX_STATION_TITLE, keys::WEB_NVOX_STATION_TEXT),
    }
}

/// Renders the page of `tab` for `router`.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
async fn render(
    state: &WebState,
    (router, headers, current, user): (String, HeaderMap, CurrentSession, CurrentUser),
    tab: Tab,
    query: Vec<(String, String)>,
) -> Response {
    let shell = Caller::new(&headers, &current, &user)
        .shell(state, tab.section(), Some(&router))
        .await;
    let target = match context::target(state, &user, &router).await {
        Ok(found) => found,
        Err(refusal) => return refusal.page(shell),
    };
    let (title, text) = words(tab);
    let mut page = PhonePage {
        shell,
        router: router.clone(),
        tabs: Tabs::new(&router, tab),
        title,
        text,
        unavailable: false,
        problem: None,
        region: None,
        history: None,
    };
    match target.context(state).await {
        Ok((facts, _domain)) if facts.catalog().lookup("nvox sip").is_none() => {
            page.unavailable = true;
        }
        Ok((facts, domain)) => {
            let controls = Controls::new(user.role(), &router)
                .with_operations(nvox::DESCRIPTOR.write_ops, Some(facts.catalog()));
            let params = Params::new(query, Vec::new());
            let offset = |name| params.text(name).parse().unwrap_or(0);
            let shown = (user.locale(), router.as_str());
            let read = match tab {
                Tab::PhoneHistory => HistoryRegion::read(
                    &domain,
                    shown,
                    &controls,
                    (offset("calls"), offset("contacts")),
                )
                .await
                .map(|region| page.history = Some(region)),
                Tab::Phone
                | Tab::PhoneLines
                | Tab::Interfaces
                | Tab::Internet
                | Tab::Wifi
                | Tab::WifiAcl
                | Tab::Mesh
                | Tab::Qos
                | Tab::AppFilter
                | Tab::KeywordFilter
                | Tab::Apps => Region::read(&domain, shown, &controls, tab)
                    .await
                    .map(|region| page.region = Some(region)),
            };
            if let Err(error) = read {
                tracing::warn!(%error, "telephony page: router read failed");
                page.problem = Some(domain_problem(&error));
            }
        }
        Err(error) => page.problem = Some(error.problem(Family::Changes)),
    }
    errors::render(&page)
}

/// `GET /ui/r/{router}/phone`: the DECT base, handsets, parallel calls, timers, the phone book's
/// and the call history's settings.
// NOT cancel-safe: see [`render`].
pub(super) async fn station(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    render(
        &state,
        (router, headers, current, user),
        Tab::Phone,
        Vec::new(),
    )
    .await
}

/// `GET /ui/r/{router}/phone/lines`: the SIP lines, their shared settings and the phone ports.
// NOT cancel-safe: see [`render`].
pub(super) async fn lines(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    render(
        &state,
        (router, headers, current, user),
        Tab::PhoneLines,
        Vec::new(),
    )
    .await
}

/// `GET /ui/r/{router}/phone/history[?calls=&contacts=]`: one page of the calls and one of the
/// phone book.
// NOT cancel-safe: see [`render`].
pub(super) async fn history(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    render(
        &state,
        (router, headers, current, user),
        Tab::PhoneHistory,
        query,
    )
    .await
}
