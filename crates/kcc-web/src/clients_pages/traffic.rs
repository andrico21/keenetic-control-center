//! `GET /ui/r/{router}/clients/traffic`: the clients that moved the most traffic and, for the
//! client the query names, its traffic over time. Read only.
//!
//! The attribute and the MAC address of the query go to the domain, which sends the attribute
//! through the catalog and refuses a MAC address the router does not list as a client before it
//! reads a series. A client's name, MAC address and address are shown to a role that may read
//! the router and are never logged.

use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{
    DomainError, RouterCtx,
    clients::traffic,
    series::{self, Rank, Window},
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};
use serde::Deserialize;

use super::{Tab, TabLink};
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    monitor_link::Link,
    nav::Section,
    page::{Localize as _, Shell},
    page_kit::{
        context::{self, Caller},
        family::Family,
        read_failure::{ReadProblem, domain_problem},
        request::with_query,
    },
    series_chart::SeriesChart,
};

/// The attributes a traffic read can chart, with the label of each.
const ATTRIBUTES: [(&str, MessageKey); 4] = [
    ("rxbytes", keys::WEB_CLIENTS_TRAFFIC_RXBYTES),
    ("txbytes", keys::WEB_CLIENTS_TRAFFIC_TXBYTES),
    ("rxspeed", keys::WEB_CLIENTS_TRAFFIC_RXSPEED),
    ("txspeed", keys::WEB_CLIENTS_TRAFFIC_TXSPEED),
];

/// How many clients the ranking asks the router for.
const RANK: u32 = 20;

/// What the page was asked for.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct Selection {
    /// The attribute to rank and chart by.
    attribute: Option<String>,
    /// The client whose series to draw.
    mac: Option<String>,
}

/// One client of the ranking.
#[derive(Debug)]
struct Entry {
    /// The client's name.
    name: String,
    /// The client's MAC address.
    mac: String,
    /// The client's address.
    ip: String,
    /// The measured value.
    value: String,
    /// The link to the client's series.
    href: String,
}

/// The page.
#[derive(Template)]
#[template(path = "pages/clients_traffic.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// The local network tabs.
    tabs: Vec<TabLink>,
    /// The attributes, the shown one marked.
    attributes: Vec<Link>,
    /// The ranking, when the router answered.
    entries: Vec<Entry>,
    /// The drawn series of the chosen client.
    chart: Option<SeriesChart>,
    /// What to say instead of a ranking or a chart.
    note: Option<String>,
    /// Why the router could not be read.
    problem: Option<ReadProblem>,
}

localized!(Page);

/// The message `key` in `locale`.
fn said(locale: Locale, key: MessageKey) -> String {
    tr(locale, key, None)
}

/// The link to the traffic page of `router` charting `attribute`, for `mac` when given.
fn href(router: &str, attribute: &str, mac: Option<&str>) -> String {
    let mut pairs = vec![("attribute", attribute)];
    pairs.extend(mac.map(|address| ("mac", address)));
    with_query(&format!("/ui/r/{router}/clients/traffic"), &pairs)
}

/// One ranking row as the page shows it.
fn entry(rank: Rank, router: &str, attribute: &str) -> Entry {
    let value = rank
        .values
        .get(attribute)
        .map_or_else(String::new, ToString::to_string);
    let href = href(router, attribute, rank.mac.as_deref());
    Entry {
        name: rank.name.unwrap_or_default(),
        mac: rank.mac.unwrap_or_default(),
        ip: rank.ip.unwrap_or_default(),
        value,
        href,
    }
}

/// Reads the ranking and, for a chosen client, its series into `page`.
///
/// # Errors
///
/// Returns the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn fill(
    page: &mut Page,
    domain: &RouterCtx,
    selection: &Selection,
    locale: Locale,
) -> Result<(), DomainError> {
    let attribute = selection.attribute.as_deref().unwrap_or("rxbytes");
    let window = Window::new(attribute, None);
    let ranking = traffic::read_summary(domain, window, Some(RANK)).await?;
    page.entries = ranking
        .rows
        .into_iter()
        .map(|rank| entry(rank, &page.router, attribute))
        .collect();
    if let Some(mac) = selection.mac.as_deref() {
        let found = traffic::read_series(domain, mac, window).await?;
        let title = said(locale, keys::WEB_CLIENTS_TRAFFIC_TITLE);
        match SeriesChart::of(&found, &title, locale) {
            Some(chart) => page.chart = Some(chart),
            None => page.note = Some(said(locale, keys::WEB_MONITOR_CHART_EMPTY)),
        }
    }
    if page.entries.is_empty() && page.note.is_none() {
        page.note = Some(said(locale, keys::WEB_CLIENTS_TRAFFIC_NONE));
    }
    Ok(())
}

/// `GET /ui/r/{router}/clients/traffic`: the ranking and the chosen client's series.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(selection): Query<Selection>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    let shell = Caller::new(&headers, &current, &user)
        .shell(&state, Section::Clients, Some(&router))
        .await;
    let target = match context::target(&state, &user, &router).await {
        Ok(found) => found,
        Err(refusal) => return refusal.page(shell),
    };
    let locale = user.locale();
    let shown = selection.attribute.as_deref().unwrap_or("rxbytes");
    let mut page = Page {
        shell,
        tabs: Tab::Clients.links(&router),
        attributes: ATTRIBUTES
            .iter()
            .map(|(attribute, label)| {
                Link::new(
                    href(&router, attribute, selection.mac.as_deref()),
                    said(locale, *label),
                    shown == *attribute,
                )
            })
            .collect(),
        router: router.clone(),
        entries: Vec::new(),
        chart: None,
        note: None,
        problem: None,
    };
    match target.context(&state).await {
        Ok((_, domain)) => match fill(&mut page, &domain, &selection, locale).await {
            Ok(()) => {}
            Err(error) if series::is_unavailable(&error) => {
                page.note = Some(said(locale, keys::WEB_MONITOR_UNAVAILABLE));
            }
            Err(DomainError::ItemAbsent) => {
                page.note = Some(said(locale, keys::WEB_CLIENTS_TRAFFIC_UNKNOWN));
            }
            Err(error) => {
                tracing::warn!(%error, "clients traffic page: router read failed");
                page.problem = Some(domain_problem(&error));
            }
        },
        Err(error) => page.problem = Some(error.problem(Family::Changes)),
    }
    errors::render(&page)
}
