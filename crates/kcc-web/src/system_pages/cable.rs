//! The cable test and the self-test at `/ui/r/{router}/system/cable`.
//!
//! The page lists the Ethernet ports with the result of their last cable test and Test cable
//! where the role may run it, and the router's self-test as the rows it answered.
//!
//! The test takes the port's link down for a moment, and the router does not say which port
//! carries kcc's connection, so every test is a management change: the kit asks first and the
//! change runs inside the fail-safe timer.

use askama::Template;
use axum::{
    Form,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use kcc_domain::{
    RouterCtx,
    interfaces::read_interfaces,
    monitor::{self, models::ReportRow, read},
};
use kcc_i18n::keys;

use super::{
    capture_actions::CABLE,
    capture_tables,
    shared::Visit,
    tabs::{Tab, TabBar},
};
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    page::{Localize as _, Shell},
    page_kit::{action::Operation, gate::Controls, read_failure::ReadProblem},
    table::{rows::TableQuery, view::TableView},
};

/// The most Ethernet ports the page tests and reads results for.
const MAX_PORTS: usize = 16;

/// The page.
#[derive(Template)]
#[template(path = "pages/system_cable.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// The system tabs.
    tabs: TabBar,
    /// Router profile id.
    router: String,
    /// Why the router could not be read.
    problem: Option<ReadProblem>,
    /// The Ethernet ports and their last cable result.
    ports: TableView,
    /// The self-test rows.
    self_test: Vec<ReportRow>,
}

localized!(Page);

/// One Ethernet port and the rows of its last cable test.
#[derive(Debug, Clone)]
pub(super) struct Port {
    /// The port's name.
    name: String,
    /// The rows of the last cable test; none when the router reports no result.
    result: Vec<ReportRow>,
}

impl Port {
    /// The port's name.
    pub(super) fn name(&self) -> &str {
        &self.name
    }

    /// The rows of the last cable test.
    pub(super) fn result(&self) -> &[ReportRow] {
        &self.result
    }
}

/// The Ethernet ports of the router, each with the rows of its last cable test.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn ports(domain: &RouterCtx) -> Vec<Port> {
    let Ok(listed) = read_interfaces(domain).await else {
        return Vec::new();
    };
    let mut names: Vec<String> = listed
        .iter()
        .filter(|(_, row)| row.kind.as_deref() == Some("Port"))
        .map(|(key, row)| row.id.clone().unwrap_or_else(|| key.clone()))
        .collect();
    names.sort();
    names.truncate(MAX_PORTS);
    let mut found = Vec::new();
    for name in names {
        let result = read::cable_result(domain, &name).await.unwrap_or_default();
        found.push(Port { name, result });
    }
    found
}

/// `GET /ui/r/{router}/system/cable`: the ports with their last cable test and the self-test.
// NOT cancel-safe: it only reads router state to render the page, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn page(
    State(state): State<WebState>,
    Path(router): Path<String>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
    Form(_query): Form<TableQuery>,
) -> Response {
    let (shell, reading) = match Visit::new(&headers, &current, &user)
        .open(&state, &router)
        .await
    {
        Ok(opened) => opened,
        Err(refusal) => return refusal.into_response(),
    };
    let locale = user.locale();
    let mut page = Page {
        shell,
        tabs: TabBar::new(router.clone(), Tab::Cable),
        router: router.clone(),
        problem: None,
        ports: capture_tables::ports(&[], (false, &router, locale)),
        self_test: Vec::new(),
    };
    match reading {
        Ok((facts, domain)) => {
            let controls = Controls::new(user.role(), &router)
                .with_operations(monitor::DESCRIPTOR.write_ops, Some(facts.catalog()));
            let testing = |operation: Operation| operation.offered(&controls, facts.catalog());
            page.ports =
                capture_tables::ports(&ports(&domain).await, (testing(CABLE), &router, locale));
            page.self_test = read::self_test(&domain).await.unwrap_or_default();
        }
        Err(message) => page.problem = Some(message),
    }
    errors::render(&page)
}
