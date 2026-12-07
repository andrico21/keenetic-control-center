//! The active connections of the port forwarding page.
//!
//! The router answers every connection at once; kcc shows them 200 a page, sorted and
//! filtered within the page, with links to the previous page and, when rows follow, the
//! next one.

use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use kcc_domain::{
    DomainError, RouterCtx,
    nat::{
        conntrack::{self, Family},
        model::NatPage,
        read::{PAGE_SIZE, sessions_page},
    },
};
use kcc_i18n::keys;

use super::{
    session_region::{SessionsQuery, region},
    views::{View, views},
};
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    page_kit::{
        read_failure::domain_problem,
        request::{missing, rendered},
    },
    routing_page::frame::{Frame, Tab, Visit},
};

/// Which table of connections a view shows.
#[derive(Clone, Copy)]
enum Source {
    /// The NAT table (`show ip nat`).
    Nat,
    /// A connection tracking table.
    Conntrack(Family),
}

impl Source {
    /// The view of the page switch the table is.
    const fn view(self) -> View {
        match self {
            Self::Nat => View::Sessions,
            Self::Conntrack(Family::Ipv4) => View::ConntrackIpv4,
            Self::Conntrack(_) => View::ConntrackIpv6,
        }
    }

    /// The path of the view on `router`, without its query.
    fn base(self, router: &str) -> String {
        match self {
            Self::Nat => format!("/ui/r/{router}/nat/sessions"),
            Self::Conntrack(family) => {
                format!("/ui/r/{router}/nat/conntrack/{}", family.name())
            }
        }
    }

    /// The page at row `offset`, as a page of NAT sessions and the lines kcc could not read.
    ///
    /// # Errors
    ///
    /// Returns the domain's error when the router cannot be read or its table does not decode.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, a single read request.
    async fn read(
        self,
        domain: &RouterCtx,
        offset: usize,
    ) -> Result<(NatPage, usize), DomainError> {
        match self {
            Self::Nat => Ok((sessions_page(domain, offset).await?, 0)),
            Self::Conntrack(family) => {
                let page = conntrack::read_page(domain, family, offset).await?;
                Ok((page.sessions(), page.unread))
            }
        }
    }
}

/// `GET /ui/r/{router}/nat/sessions?q=&sort=&dir=&page=`: one page of connections.
// NOT cancel-safe: it only reads router state to render the region, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn sessions(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<SessionsQuery>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    show(
        &state,
        &router,
        Source::Nat,
        (&query, &headers, &current, &user),
    )
    .await
}

/// `GET /ui/r/{router}/nat/conntrack/{table}?q=&sort=&dir=&page=`: one page of the IPv4 or
/// IPv6 connection tracking table; any other table is 404.
// NOT cancel-safe: it only reads router state to render the region, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn conntrack(
    State(state): State<WebState>,
    Path((router, table)): Path<(String, String)>,
    Query(query): Query<SessionsQuery>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    let Some(family) = Family::from_name(&table) else {
        return missing().into_response();
    };
    show(
        &state,
        &router,
        Source::Conntrack(family),
        (&query, &headers, &current, &user),
    )
    .await
}

/// The page of `source` on `router`, for the request's query, headers, session and user.
// NOT cancel-safe: it only reads router state to render the region, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
async fn show(
    state: &WebState,
    router: &str,
    source: Source,
    (query, headers, current, user): (&SessionsQuery, &HeaderMap, &CurrentSession, &CurrentUser),
) -> Response {
    let visit = Visit::new(headers, current, user);
    let (shell, reading) = match visit.open(state, router, Tab::Nat).await {
        Ok(found) => found,
        Err(answer) => return answer.into_response(),
    };
    let locale = shell.locale();
    let frame = Frame::new(shell, router, Tab::Nat)
        .with_views(keys::WEB_NAT_VIEWS, views(router, source.view()));
    let page = query.page_number();
    let region = match reading {
        Ok((_facts, domain)) => {
            let offset = page.saturating_sub(1).saturating_mul(PAGE_SIZE);
            match source.read(&domain, offset).await {
                Ok((found, unread)) => Ok(rendered(&region(
                    (&found, unread),
                    query,
                    (&source.base(router), page, locale),
                ))),
                Err(error) => {
                    tracing::warn!(%error, "port forwarding page: connections unavailable");
                    Err(domain_problem(&error))
                }
            }
        }
        Err(problem) => Err(problem),
    };
    frame.show(region)
}
