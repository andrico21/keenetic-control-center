//! Dynamic DNS at `/ui/r/{router}/system/ddns`.
//!
//! The router's dynamic DNS profiles in a filterable table, with how each profile's last
//! update went, Add profile, Edit and Remove where the role may change them.
//!
//! The profile password is write-only: the table says whether the router holds one, and
//! no page, log or audit entry carries it.

use askama::Template;
use axum::{
    Form,
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use kcc_domain::{
    RouterCtx,
    dyndns::{self, models::Profile},
};
use kcc_i18n::keys;

use super::{
    ddns_table,
    shared::Visit,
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
#[template(path = "pages/system_ddns.html")]
struct Page {
    /// Page shell.
    shell: Shell,
    /// The system tabs.
    tabs: TabBar,
    /// Router profile id.
    router: String,
    /// Why the profiles could not be read.
    problem: Option<ReadProblem>,
    /// Whether the role may add profiles.
    add: bool,
    /// The profiles.
    region: Option<Region>,
}

localized!(Page);

/// The profiles table; a change sends it again out of band.
#[derive(Template)]
#[template(path = "partials/system_ddns_region.html")]
struct Region {
    /// Locale carrier.
    shell: Shell,
    /// The profiles shown.
    table: TableView,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(Region);
fragment!(Region);

/// One profile as the table shows it, with how its last update went.
#[derive(Debug, Clone)]
pub(crate) struct Entry {
    /// What the router keeps of the profile.
    profile: Profile,
    /// The result of the last update, as the router words it.
    status: Option<String>,
    /// The router's message about it.
    message: Option<String>,
}

impl Row for Entry {
    const COLUMNS: &'static [&'static str] =
        &["name", "service", "domain", "username", "password", "state"];
    const DEFAULT: Sort = Sort::new("name", Direction::Ascending);

    fn key(&self, column: &str) -> SortKey {
        let text =
            |value: &Option<String>| value.as_deref().map_or(SortKey::Missing, SortKey::text);
        match column {
            "service" => text(&self.profile.service),
            "domain" => text(&self.profile.domain),
            "username" => text(&self.profile.username),
            "password" => SortKey::Number(i128::from(self.profile.password_set)),
            "state" => text(&self.status),
            _ => SortKey::text(&self.profile.name),
        }
    }

    fn matches(&self, needle: &str) -> bool {
        [
            Some(self.profile.name.as_str()),
            self.profile.service.as_deref(),
            self.profile.domain.as_deref(),
            self.profile.username.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|text| text.to_lowercase().contains(needle))
    }
}

impl Entry {
    /// What the router keeps of the profile.
    pub(super) const fn profile(&self) -> &Profile {
        &self.profile
    }

    /// The result of the last update.
    pub(super) fn status(&self) -> Option<&str> {
        self.status.as_deref()
    }

    /// The router's message about the last update.
    pub(super) fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }
}

/// The profiles of the router of `domain`, each with its update state.
///
/// # Errors
///
/// Returns the message to show when the router did not answer with its profiles. A router
/// that does not answer the update state still lists its profiles.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn read(domain: &RouterCtx) -> Result<Vec<Entry>, ReadProblem> {
    let profiles = dyndns::read::profiles(domain).await.map_err(|error| {
        tracing::warn!(%error, "dynamic DNS profiles could not be read");
        domain_problem(&error)
    })?;
    let states = dyndns::read::state(domain).await.unwrap_or_else(|error| {
        tracing::warn!(%error, "dynamic DNS update state could not be read");
        Vec::new()
    });
    Ok(profiles
        .into_iter()
        .map(|profile| {
            let state = states
                .iter()
                .find(|row| row.profile.as_deref() == Some(profile.name.as_str()));
            Entry {
                status: state
                    .and_then(|row| row.status.clone())
                    .filter(|text| !text.is_empty()),
                message: state
                    .and_then(|row| row.message.clone())
                    .filter(|text| !text.is_empty()),
                profile,
            }
        })
        .collect())
}

/// What the role may change on the dynamic DNS page of `router`.
pub(crate) fn controls(user: &CurrentUser, router: &str, domain: &RouterCtx) -> Controls {
    Controls::new(user.role(), router)
        .with_operations(dyndns::DESCRIPTOR.write_ops, Some(&domain.catalog))
}

/// Who looks at the dynamic DNS page of which router, and the table query of the page.
pub(crate) struct Viewer<'call> {
    /// The signed-in user.
    user: &'call CurrentUser,
    /// Router profile id.
    router: &'call str,
    /// Filter, sort and page of the table.
    query: TableQuery,
}

impl<'call> Viewer<'call> {
    /// `user` looking at the profiles of `router` as `query` asks.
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

    /// The region for `rows`.
    fn region(&self, rows: Vec<Entry>, controls: &Controls) -> Region {
        let table = Table::new(
            rows,
            &self.query,
            format!("/ui/r/{}/system/ddns", self.router),
        );
        let acts = (controls.allows("domain"), controls.allows("remove"));
        Region {
            shell: fragment_shell(self.user.locale()),
            table: ddns_table::profiles(&table, acts, (self.router, self.user.locale())),
            oob: false,
        }
    }

    /// The region read again through `domain` after a change, out of band.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    pub(crate) async fn refreshed(&self, domain: &RouterCtx) -> Option<Rendered> {
        let rows = read(domain).await.ok()?;
        let controls = controls(self.user, self.router, domain);
        rendered(&Region {
            oob: true,
            ..self.region(rows, &controls)
        })
    }
}

/// `GET /ui/r/{router}/system/ddns`: the profiles and the controls the role may use.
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
    let mut page = Page {
        shell,
        tabs: TabBar::new(router.clone(), Tab::Ddns),
        router: router.clone(),
        problem: None,
        add: false,
        region: None,
    };
    let viewer = Viewer::new(&user, &router, query);
    match reading {
        Ok((_, domain)) => {
            let controls = controls(&user, &router, &domain);
            page.add = controls.allows("create");
            match read(&domain).await {
                Ok(rows) => page.region = Some(viewer.region(rows, &controls)),
                Err(message) => page.problem = Some(message),
            }
        }
        Err(message) => page.problem = Some(message),
    }
    errors::render(&page)
}
