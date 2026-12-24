//! The internet connections page at `/ui/r/{router}/internet`.
//!
//! The internet state the router reports, every IPoE, PPPoE, L2TP and PPTP connection in a
//! filterable table ordered by priority, where Move up and Move down swap two
//! neighbours' priorities, and the router's ping-check profiles, read-only. Adding a
//! connection, a connection's settings and Delete are in `net_internet_edit` and
//! `net_internet_create`.

use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use kcc_domain::{
    DomainError, RouterCtx, internet,
    wan::{self, on_demand, on_demand::ConnectionType},
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use serde_json::Value;

use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    markup::Rendered,
    net_internet_ping::{self, ping_view},
    net_pages::{Call, Tab, Tabs, Viewer},
    net_tables::connections_view,
    net_wan::links,
    page::{Localize as _, Shell},
    page_kit::{
        context,
        context::{Caller, fragment_shell},
        family::Family,
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
        request::{rendered, with_query},
    },
    table::{
        rows::{Table, TableQuery},
        view::TableView,
    },
};

/// The page.
#[derive(Template)]
#[template(path = "pages/net_internet.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// Router profile id.
    router: String,
    /// The network pages' tab bar.
    tabs: Tabs,
    /// The connections, when the router answered.
    listing: Option<Listing>,
    /// Why the router could not be read.
    problem: Option<ReadProblem>,
    /// Whether the role may add a connection.
    can_create: bool,
}

localized!(Page);

/// `GET /ui/r/{router}/internet`: the internet state, the connections and the ping-check
/// profiles.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<TableQuery>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    let shell = Caller::new(&headers, &current, &user)
        .shell(&state, Tab::Internet.section(), Some(&router))
        .await;
    let target = match context::target(&state, &user, &router).await {
        Ok(found) => found,
        Err(refusal) => return refusal.page(shell),
    };
    let mut page = Page {
        shell,
        tabs: Tabs::new(&router, Tab::Internet),
        router: router.clone(),
        listing: None,
        problem: None,
        can_create: false,
    };
    match target.context(&state).await {
        Ok((facts, domain)) => {
            let controls = Controls::new(user.role(), &router)
                .with_operations(wan::DESCRIPTOR.write_ops, Some(facts.catalog()));
            page.can_create = controls.allows("create");
            let viewer = Call::new(&state, &user, &router, &headers).viewer(controls);
            match Listing::read(&domain, viewer, &query).await {
                Ok(listing) => page.listing = Some(listing),
                Err(error) => {
                    tracing::warn!(%error, "internet page: router read failed");
                    page.problem = Some(domain_problem(&error));
                }
            }
        }
        Err(error) => page.problem = Some(error.problem(Family::Changes)),
    }
    errors::render(&page)
}

/// The connections read back after a change, out of band, keeping the page's filter,
/// order and page.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn refreshed(call: Call<'_>, domain: &RouterCtx) -> Option<Rendered> {
    let controls = Controls::new(call.user().role(), call.router())
        .with_operations(wan::DESCRIPTOR.write_ops, Some(&domain.catalog));
    let listing = Listing::read(domain, call.viewer(controls), &call.shown_query())
        .await
        .inspect_err(|error| tracing::warn!(%error, "connections read-back failed"))
        .ok()?;
    rendered(&listing.out_of_band())
}

/// The internet state, the connections and the ping-check profiles; a change sends them
/// again out of band.
#[derive(Template)]
#[template(path = "partials/net_internet_region.html")]
struct Listing {
    /// Locale carrier.
    shell: Shell,
    /// Whether the router reaches the internet, when reported.
    online: Option<bool>,
    /// The page of connections shown.
    table: TableView,
    /// The connection types, when the router could be read.
    types: Option<Vec<Entry>>,
    /// The ping-check profiles.
    ping: TableView,
    /// Why the ping-check profiles could not be read.
    ping_problem: Option<ReadProblem>,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(Listing);
fragment!(Listing);

impl Listing {
    /// Reads the router of `domain` and cuts the page `query` asks for.
    ///
    /// # Errors
    ///
    /// Returns the router's error for the connections; an unreadable internet state is left
    /// unreported, and unreadable ping-check profiles are said so.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    async fn read(
        domain: &RouterCtx,
        viewer: Viewer,
        query: &TableQuery,
    ) -> Result<Self, DomainError> {
        let found = links(domain).await?;
        let online = internet::read_status(domain)
            .await
            .ok()
            .and_then(|status| status.extra.get("internet").and_then(Value::as_bool));
        let (profiles, ping_problem) = match internet::read_ping_check(domain).await {
            Ok(checks) => (
                checks
                    .profile
                    .map_or_default(|value| net_internet_ping::profiles(&value)),
                None,
            ),
            Err(error) => {
                tracing::warn!(%error, "ping-check profiles: router read failed");
                (Vec::new(), Some(domain_problem(&error)))
            }
        };
        let types = on_demand::read(domain)
            .await
            .inspect_err(|error| tracing::warn!(%error, "connection types: router read failed"))
            .ok();
        let (router, locale, controls) = viewer.into_parts();
        let table = Table::new(found, query, format!("/ui/r/{router}/internet"));
        Ok(Self {
            shell: fragment_shell(locale),
            table: connections_view(&router, &table, (&controls, locale)),
            types: types.map(|rows| entries(&router, &rows, (&controls, locale))),
            online,
            ping: ping_view(&profiles, locale),
            ping_problem,
            oob: false,
        })
    }

    /// The region as an out-of-band replacement of the page's.
    const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }

    /// The internet state in the reader's language.
    fn online_text(&self) -> String {
        let key = match self.online {
            Some(true) => keys::WEB_INTERNET_CONNECTED,
            Some(false) => keys::WEB_INTERNET_DISCONNECTED,
            None => keys::WEB_INTERNET_UNKNOWN,
        };
        tr(self.shell.locale(), key, None)
    }

    /// The ping-check profiles table.
    const fn ping_table(&self) -> &TableView {
        &self.ping
    }
}

/// One connection and its connection type, as the page shows it.
struct Entry {
    /// The interface name.
    name: String,
    /// Always on or On demand, translated.
    kind: String,
    /// The seconds the router tries to connect, or that it is the default.
    time: String,
    /// The dialog of the type, where the role may change it.
    type_href: Option<String>,
    /// The dialog of the time, where the role and the router allow it.
    time_href: Option<String>,
}

/// The entries of `rows`, with the changes `controls` allow.
fn entries(
    router: &str,
    rows: &[ConnectionType],
    (controls, locale): (&Controls, Locale),
) -> Vec<Entry> {
    rows.iter()
        .map(|row| {
            let dialog = |operation: &str, action: &str| {
                controls.allows(operation).then(|| {
                    with_query(
                        &format!("/ui/r/{router}/internet/{action}"),
                        &[("name", &row.id)],
                    )
                })
            };
            let kind = if row.on_demand {
                keys::WEB_INTERNET_ON_DEMAND_DEMAND
            } else {
                keys::WEB_INTERNET_ON_DEMAND_ALWAYS
            };
            Entry {
                name: row.id.clone(),
                kind: tr(locale, kind, None),
                time: row.timeout.map_or_else(
                    || tr(locale, keys::WEB_INTERNET_ON_DEMAND_DEFAULT, None),
                    |seconds| seconds.to_string(),
                ),
                type_href: dialog("on_demand", "on-demand"),
                time_href: dialog("on_demand_timeout", "on-demand-timeout"),
            }
        })
        .collect()
}
