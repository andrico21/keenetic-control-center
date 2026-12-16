//! Packet capture at `/ui/r/{router}/system/capture`: the capture rules and how each
//! capture stands.
//!
//! A rule is set from a dialog and never starts the capture; Start refuses a capture nothing
//! bounds. The catalog classes every capture command Destructive (a capture writes to the
//! router's storage): the router name is typed to confirm.
//!
//! Captured frames are private: the page shows the rule and the counters the router reports
//! and nothing is logged.

use askama::Template;
use axum::{
    Form,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use kcc_domain::{
    RouterCtx,
    monitor::{
        self,
        models::{CaptureRule, CaptureStatus},
        read,
    },
};
use kcc_i18n::keys;

use super::{
    capture_actions::{RESET, SET, START},
    capture_tables,
    shared::Visit,
    tabs::{Tab, TabBar},
};
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    errors,
    page::{Localize as _, Shell},
    page_kit::{
        action::Operation,
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
    },
    table::{rows::TableQuery, view::TableView},
};

/// The page.
#[derive(Template)]
#[template(path = "pages/system_capture.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// The system tabs.
    tabs: TabBar,
    /// Router profile id.
    router: String,
    /// Why the capture could not be read.
    problem: Option<ReadProblem>,
    /// Whether the role may set a rule.
    add: bool,
    /// Whether the router's firmware has the capture commands.
    available: bool,
    /// The capture rules.
    rules: Option<TableView>,
}

localized!(Page);

/// One capture rule with how its capture stands.
#[derive(Debug, Clone)]
pub(super) struct Entry {
    /// The rule.
    rule: CaptureRule,
    /// The router's status of the interface's capture.
    status: Option<CaptureStatus>,
}

impl Entry {
    /// The rule.
    pub(super) const fn rule(&self) -> &CaptureRule {
        &self.rule
    }

    /// Whether the capture runs: the router's status of the interface says so, or, when the
    /// status lists no such interface, the rule holds the line that starts it.
    pub(super) fn running(&self) -> bool {
        self.status
            .as_ref()
            .map_or(self.rule.enabled, |row| row.started)
    }

    /// Frames written, when the router reports them.
    pub(super) fn frames(&self) -> Option<u64> {
        self.status.as_ref()?.frames_captured
    }
}

/// The capture rules, each with its status.
///
/// # Errors
///
/// Returns the message to show when the router did not answer with its rules.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn entries(domain: &RouterCtx) -> Result<Vec<Entry>, ReadProblem> {
    let rules = read::rules(domain).await.map_err(|error| {
        tracing::warn!(%error, "router capture rules could not be read");
        domain_problem(&error)
    })?;
    let statuses = read::status(domain).await.unwrap_or_else(|error| {
        tracing::warn!(%error, "router capture status could not be read");
        Vec::new()
    });
    Ok(rules
        .into_iter()
        .map(|rule| Entry {
            status: statuses
                .iter()
                .find(|row| row.interface == rule.interface)
                .cloned(),
            rule,
        })
        .collect())
}

/// `GET /ui/r/{router}/system/capture`: the capture rules and the controls the role may use.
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
        tabs: TabBar::new(router.clone(), Tab::Capture),
        router: router.clone(),
        problem: None,
        add: false,
        available: false,
        rules: None,
    };
    match reading {
        Ok((facts, domain)) => {
            let controls = Controls::new(user.role(), &router)
                .with_operations(monitor::DESCRIPTOR.write_ops, Some(facts.catalog()));
            let offered = |operation: Operation| operation.offered(&controls, facts.catalog());
            let (set, start, reset) = (offered(SET), offered(START), offered(RESET));
            page.available = facts
                .catalog()
                .lookup("monitor capture interface")
                .is_some();
            page.add = set;
            match entries(&domain).await {
                Ok(found) => {
                    page.rules = Some(capture_tables::rules(
                        &found,
                        (start, reset, set),
                        (&router, locale),
                    ));
                }
                Err(message) => page.problem = Some(message),
            }
        }
        Err(message) => page.problem = Some(message),
    }
    errors::render(&page)
}
