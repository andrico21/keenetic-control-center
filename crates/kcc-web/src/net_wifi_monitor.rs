//! The Wi-Fi monitor at `/ui/r/{router}/wifi/monitor`: a radio's channels, the utilisation of
//! its channel and the spectrum of a channel over time, read only.
//!
//! The query names the radio, the view (`channels`, `utilization`, `spectrum`), the channel of
//! a spectrum and the attribute of a series. Every value goes to the domain, which refuses an
//! unlisted radio or an attribute the catalog does not know before it asks the router; a router
//! whose model lacks the series says so on the page instead of failing.

use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{
    DomainError, RouterCtx,
    series::{self, Window},
    wifi::{self, monitor},
};
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};
use serde::Deserialize;

use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    monitor_link::Link,
    net_pages::{Tab, Tabs},
    page::{Localize as _, Shell},
    page_kit::{
        context::{self, Caller},
        family::Family,
        read_failure::{ReadProblem, domain_problem},
        request::with_query,
    },
    series_chart::SeriesChart,
    table::{cells::Cell, head::Head, view::TableView},
};

/// The attributes of a channel-utilisation series.
const UTILIZATION: [&str; 2] = ["load", "valid"];

/// The attributes of a spectrum series.
const SPECTRUM: [&str; 5] = ["active", "dfs", "load", "radar", "valid"];

/// The table class of every network table.
const CLASS: &str = "table net-table";

/// What the page was asked for.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct Selection {
    /// The radio.
    radio: Option<String>,
    /// `channels`, `utilization` or `spectrum`.
    view: Option<String>,
    /// The channel of a spectrum.
    channel: Option<u32>,
    /// The attribute of a series.
    attribute: Option<String>,
}

/// The views of the page.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum View {
    /// The channels of the radio.
    Channels,
    /// The utilisation of the radio's channel.
    Utilization,
    /// The spectrum of one channel.
    Spectrum,
}

impl View {
    /// Every view, in the order of the page.
    const ALL: [Self; 3] = [Self::Utilization, Self::Spectrum, Self::Channels];

    /// The view the query names; the utilisation when it names none or an unknown one.
    fn of(word: Option<&str>) -> Self {
        Self::ALL
            .into_iter()
            .find(|view| Some(view.slug()) == word)
            .unwrap_or(Self::Utilization)
    }

    /// The word of the query.
    const fn slug(self) -> &'static str {
        match self {
            Self::Channels => "channels",
            Self::Utilization => "utilization",
            Self::Spectrum => "spectrum",
        }
    }

    /// The label of the view.
    const fn label(self) -> MessageKey {
        match self {
            Self::Channels => keys::WEB_WIFI_MONITOR_CHANNELS,
            Self::Utilization => keys::WEB_WIFI_MONITOR_UTILIZATION,
            Self::Spectrum => keys::WEB_WIFI_MONITOR_SPECTRUM,
        }
    }

    /// The attributes a series of the view can chart.
    const fn attributes(self) -> &'static [&'static str] {
        match self {
            Self::Channels => &[],
            Self::Utilization => &UTILIZATION,
            Self::Spectrum => &SPECTRUM,
        }
    }
}

/// The page.
#[derive(Template)]
#[template(path = "pages/net_wifi_monitor.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// The network pages' tab bar.
    tabs: Tabs,
    /// The radios the router lists, the shown one marked.
    radios: Vec<Link>,
    /// The views, the shown one marked.
    views: Vec<Link>,
    /// The attributes of the shown series, the shown one marked.
    attributes: Vec<Link>,
    /// The channels, as a table.
    channels: Option<TableView>,
    /// Links to the spectrum of each channel.
    spectra: Vec<Link>,
    /// The series, drawn.
    chart: Option<SeriesChart>,
    /// What to say instead of a chart or a table.
    note: Option<String>,
    /// Why the router could not be read.
    problem: Option<ReadProblem>,
}

localized!(Page);

/// What a read of the shown view produced.
#[derive(Default)]
struct Shown {
    /// The channels table.
    channels: Option<TableView>,
    /// The spectrum links.
    spectra: Vec<Link>,
    /// The drawn series.
    chart: Option<SeriesChart>,
    /// The note that replaces them.
    note: Option<String>,
}

/// The message `key` in `locale`.
fn said(locale: Locale, key: MessageKey) -> String {
    tr(locale, key, None)
}

/// The link to `view` of `radio`, with the `extra` members of the query.
fn href(router: &str, (radio, view): (&str, View), extra: &[(&str, &str)]) -> String {
    let mut pairs = vec![("radio", radio), ("view", view.slug())];
    pairs.extend_from_slice(extra);
    with_query(&format!("/ui/r/{router}/wifi/monitor"), &pairs)
}

/// A shown view that is only `note`.
fn noted(locale: Locale, key: MessageKey) -> Shown {
    Shown {
        note: Some(said(locale, key)),
        ..Shown::default()
    }
}

/// The channels of `radio` as a table, and a link to the spectrum of each.
///
/// # Errors
///
/// Returns the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn channels(
    domain: &RouterCtx,
    radio: &str,
    (router, locale): (&str, Locale),
) -> Result<Shown, DomainError> {
    let found = monitor::read_channels(domain, radio).await?;
    let numbers: Vec<u64> = found.rows.iter().filter_map(|row| row.number).collect();
    if numbers.is_empty() {
        return Ok(noted(locale, keys::WEB_WIFI_MONITOR_NO_CHANNELS));
    }
    let head = Head::plain(said(locale, keys::WEB_WIFI_MONITOR_CHANNEL));
    let table = numbers
        .iter()
        .fold(TableView::new(CLASS).head(head), |table, number| {
            table.row(vec![Cell::text(number.to_string()).class("numeric")])
        });
    let spectra = numbers
        .iter()
        .map(|number| {
            let text = number.to_string();
            let target = href(router, (radio, View::Spectrum), &[("channel", &text)]);
            Link::new(target, text, false)
        })
        .collect();
    Ok(Shown {
        channels: Some(table),
        spectra,
        ..Shown::default()
    })
}

/// The series of `view` for `radio`, drawn.
///
/// # Errors
///
/// Returns the read's error, a refusal of the radio, attribute or channel included.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn drawn(
    domain: &RouterCtx,
    (radio, view): (&str, View),
    selection: &Selection,
    locale: Locale,
) -> Result<Shown, DomainError> {
    let window = Window::new(selection.attribute.as_deref().unwrap_or("load"), None);
    let found = match (view, selection.channel) {
        (View::Spectrum, Some(channel)) => {
            monitor::read_spectrum(domain, (radio, channel), window).await?
        }
        (View::Spectrum, None) => {
            return Ok(noted(locale, keys::WEB_WIFI_MONITOR_PICK_CHANNEL));
        }
        (View::Utilization | View::Channels, _) => {
            monitor::read_utilization(domain, radio, window).await?
        }
    };
    let title = said(locale, view.label());
    Ok(SeriesChart::of(&found, &title, locale).map_or_else(
        || noted(locale, keys::WEB_MONITOR_CHART_EMPTY),
        |chart| Shown {
            chart: Some(chart),
            ..Shown::default()
        },
    ))
}

/// The links that choose the view and the attribute of `radio` and the read of the shown view.
///
/// # Errors
///
/// Returns the read's error.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn show(
    page: &mut Page,
    domain: &RouterCtx,
    (radio, view): (&str, View),
    selection: &Selection,
    locale: Locale,
) -> Result<(), DomainError> {
    page.views = View::ALL
        .into_iter()
        .map(|each| {
            Link::new(
                href(&page.router, (radio, each), &[]),
                said(locale, each.label()),
                each == view,
            )
        })
        .collect();
    let shown_attribute = selection.attribute.as_deref().unwrap_or("load");
    let picked = selection.channel.map(|number| number.to_string());
    page.attributes = view
        .attributes()
        .iter()
        .map(|attribute| {
            let mut extra = vec![("attribute", *attribute)];
            extra.extend(picked.as_deref().map(|number| ("channel", number)));
            Link::new(
                href(&page.router, (radio, view), &extra),
                (*attribute).to_owned(),
                shown_attribute == *attribute,
            )
        })
        .collect();
    let read = match view {
        View::Channels => channels(domain, radio, (&page.router, locale)).await,
        View::Utilization | View::Spectrum => drawn(domain, (radio, view), selection, locale).await,
    };
    let found = match read {
        Ok(found) => found,
        Err(error) if series::is_unavailable(&error) => {
            noted(locale, keys::WEB_MONITOR_UNAVAILABLE)
        }
        Err(error) => return Err(error),
    };
    page.channels = found.channels;
    page.spectra = found.spectra;
    page.chart = found.chart;
    page.note = found.note;
    Ok(())
}

/// Reads the radios and the shown view into `page`.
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
    let view = View::of(selection.view.as_deref());
    let radios = wifi::read_radios(domain).await?;
    let chosen = selection
        .radio
        .as_deref()
        .filter(|wanted| radios.contains_key(*wanted))
        .or_else(|| radios.keys().next().map(String::as_str));
    page.radios = radios
        .keys()
        .map(|name| {
            Link::new(
                href(&page.router, (name, view), &[]),
                name.clone(),
                Some(name.as_str()) == chosen,
            )
        })
        .collect();
    let Some(radio) = chosen else {
        page.note = Some(said(locale, keys::WEB_WIFI_MONITOR_NO_RADIO));
        return Ok(());
    };
    show(page, domain, (radio, view), selection, locale).await
}

/// `GET /ui/r/{router}/wifi/monitor`: the radios, and the view of the radio the query names.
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
        .shell(&state, Tab::Wifi.section(), Some(&router))
        .await;
    let target = match context::target(&state, &user, &router).await {
        Ok(found) => found,
        Err(refusal) => return refusal.page(shell),
    };
    let mut page = Page {
        shell,
        tabs: Tabs::new(&router, Tab::Wifi),
        router: router.clone(),
        radios: Vec::new(),
        views: Vec::new(),
        attributes: Vec::new(),
        channels: None,
        spectra: Vec::new(),
        chart: None,
        note: None,
        problem: None,
    };
    match target.context(&state).await {
        Ok((_, domain)) => {
            if let Err(error) = fill(&mut page, &domain, &selection, user.locale()).await {
                tracing::warn!(%error, "Wi-Fi monitor page: router read failed");
                page.problem = Some(domain_problem(&error));
            }
        }
        Err(error) => page.problem = Some(error.problem(Family::Changes)),
    }
    errors::render(&page)
}
