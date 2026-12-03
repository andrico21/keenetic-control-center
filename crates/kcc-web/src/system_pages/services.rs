//! The router's services at `/ui/r/{router}/system/services`: every service the router's
//! catalog knows, whether the router's configuration turns it on, and Turn on or Turn off
//! where the role may change it.
//!
//! HTTP, SSH and Telnet carry management access: switching them is a management change.
//! It needs the change's own `Write`, as the shared rule asks of a management change, asks
//! first with the kit's dialog explaining the fail-safe timer, and runs inside that timer.

use askama::Template;
use axum::{
    Form,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use kcc_app::permissions::Permission;
use kcc_catalog::{Catalog, CommandSource, Risk};
use kcc_domain::{RouterCtx, configuration::SafetyNet, services};
use kcc_i18n::keys;

use super::{
    shared::Visit,
    tables,
    tabs::{Tab, TabBar},
};
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    markup::Rendered,
    page::{Localize as _, Shell},
    page_kit::{
        context::fragment_shell,
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
        request::rendered,
    },
    table::{
        Direction, Sort,
        rows::{Row, SortKey, Table, TableQuery},
        view::TableView,
    },
};

/// The page.
#[derive(Template)]
#[template(path = "pages/system_services.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// The system tabs.
    tabs: TabBar,
    /// Router profile id.
    router: String,
    /// Why the services could not be read.
    problem: Option<ReadProblem>,
    /// The services.
    region: Option<Region>,
}

localized!(Page);

/// The services table; a change sends it again out of band.
#[derive(Template)]
#[template(path = "partials/system_services_region.html")]
struct Region {
    /// Locale carrier.
    shell: Shell,
    /// The services shown.
    table: TableView,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(Region);
fragment!(Region);

/// One service as the table shows it.
#[derive(Debug, Clone)]
pub(super) struct Service {
    /// Catalog service name, such as `ssh`.
    name: String,
    /// Whether the configuration turns it on.
    on: bool,
    /// Whether it carries management access.
    management: bool,
    /// Whether the router's catalog has `service <name>`, so kcc can switch it: a service the
    /// configuration turns on and the catalog lacks is listed, not switched.
    known: bool,
}

impl Row for Service {
    const COLUMNS: &'static [&'static str] = &["name", "state"];
    const DEFAULT: Sort = Sort::new("name", Direction::Ascending);

    fn key(&self, column: &str) -> SortKey {
        match column {
            "state" => SortKey::Number(i128::from(!self.on)),
            _ => SortKey::text(&self.name),
        }
    }

    fn matches(&self, needle: &str) -> bool {
        self.name.contains(needle)
    }
}

impl Service {
    /// Catalog service name.
    pub(super) fn name(&self) -> &str {
        &self.name
    }

    /// Whether the configuration turns it on.
    pub(super) const fn on(&self) -> bool {
        self.on
    }

    /// Whether it carries management access.
    pub(super) const fn management(&self) -> bool {
        self.management
    }

    /// Whether kcc can switch it: the router's catalog has the service.
    pub(super) const fn known(&self) -> bool {
        self.known
    }
}

/// The service names the router's catalog knows, one word each, that kcc can switch on and
/// off.
///
/// A service only the router's own command tree names has no `no` form established, so kcc
/// could not switch it off: it stays listed when the configuration turns it on, not switched.
pub(crate) fn known(catalog: &Catalog) -> Vec<String> {
    catalog
        .commands()
        .filter(|command| command.source == CommandSource::Manual || command.prefix_no)
        .filter_map(|command| command.path.strip_prefix("service "))
        .filter(|name| !name.contains(' '))
        .map(str::to_owned)
        .collect()
}

/// The services of the router of `domain`: every service its catalog knows, on as its
/// configuration says, and every service the configuration turns on that the catalog lacks
/// (listed, not switched).
///
/// # Errors
///
/// Returns the message to show when the router did not answer with its services.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn read(domain: &RouterCtx) -> Result<Vec<Service>, ReadProblem> {
    let configured = services::read_services(domain).await.map_err(|error| {
        tracing::warn!(%error, "router services could not be read");
        domain_problem(&error)
    })?;
    let catalog = known(&domain.catalog);
    let mut rows: Vec<Service> = catalog
        .iter()
        .map(|name| Service {
            on: configured.iter().any(|service| {
                service.name.as_deref() == Some(name.as_str()) && service.enabled != Some(false)
            }),
            management: services::service_risk(name) == Risk::Management,
            known: true,
            name: name.clone(),
        })
        .collect();
    rows.extend(configured.iter().filter_map(|service| {
        let name = service.name.as_deref()?;
        (service.enabled != Some(false) && !catalog.iter().any(|known| known == name)).then(|| {
            Service {
                name: name.to_owned(),
                on: true,
                management: false,
                known: false,
            }
        })
    }));
    Ok(rows)
}

/// Who looks at the services of which router, and the table query of the page.
pub(crate) struct Viewer<'call> {
    /// The signed-in user.
    user: &'call CurrentUser,
    /// Router profile id.
    router: &'call str,
    /// Filter, sort and page of the table.
    query: TableQuery,
}

impl<'call> Viewer<'call> {
    /// `user` looking at the services of `router` as `query` asks.
    pub(crate) const fn new(
        user: &'call CurrentUser,
        router: &'call str,
        query: TableQuery,
    ) -> Self {
        Self {
            user,
            router,
            query,
        }
    }

    /// The services region for `rows`.
    fn region(&self, rows: Vec<Service>) -> Region {
        let controls = Controls::new(self.user.role(), self.router);
        let table = Table::new(
            rows,
            &self.query,
            format!("/ui/r/{}/system/services", self.router),
        );
        // Both come from the shared rule of what a change of each risk needs; they are
        // equal while a management change needs no more than its own permission, and the
        // table follows the rule if that changes.
        let switches = (
            controls.permits(&SafetyNet::required(Permission::Write, Risk::Write)),
            controls.permits(&SafetyNet::required(Permission::Write, Risk::Management)),
        );
        Region {
            shell: fragment_shell(self.user.locale()),
            table: tables::services(&table, switches, (self.router, self.user.locale())),
            oob: false,
        }
    }

    /// The services region read again through `domain` after a change, out of band.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn refreshed(&self, domain: &RouterCtx) -> Option<Rendered> {
        let rows = read(domain).await.ok()?;
        rendered(&Region {
            oob: true,
            ..self.region(rows)
        })
    }
}

/// `GET /ui/r/{router}/system/services`: the services and the switches the role may use.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
    Form(query): Form<TableQuery>,
) -> Response {
    let (shell, reading) = match Visit::new(&headers, &current, &user)
        .open(&state, &router)
        .await
    {
        Ok(opened) => opened,
        Err(refusal) => return refusal.into_response(),
    };
    let viewer = Viewer::new(&user, &router, query);
    let (region, problem) = match reading {
        Ok((_, domain)) => match read(&domain).await {
            Ok(rows) => (Some(viewer.region(rows)), None),
            Err(message) => (None, Some(message)),
        },
        Err(message) => (None, Some(message)),
    };
    errors::render(&Page {
        shell,
        tabs: TabBar::new(router.clone(), Tab::Services),
        router,
        problem,
        region,
    })
}
