//! The IPv6 firewall views: rules, applied lists and UPnP pinholes.

use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use kcc_catalog::Catalog;
use kcc_domain::{
    RouterCtx,
    firewall::{descriptor::DESCRIPTOR, model::Direction as AclDirection, read as firewall_read},
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{
    grid::NoteRegion,
    grids::{bindings_grid, rules_grid, upnp_grid},
};
use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    clients_pages::TabLink,
    markup::Rendered,
    page_kit::{gate::Controls, read_failure::ReadProblem, request::rendered},
    routing_page::frame::{Frame, Tab, Visit, view},
    table::rows::TableQuery,
};

/// What the page shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Spot {
    /// The rules of every list.
    Rules,
    /// The lists applied to interfaces.
    Bindings,
    /// The pinholes UPnP clients opened.
    Upnp,
}

/// What the role may change on the router: rules, and which list applies where.
pub(crate) fn controls(user: &CurrentUser, router: &str, catalog: &Catalog) -> (bool, bool) {
    let allowed =
        Controls::new(user.role(), router).with_operations(DESCRIPTOR.write_ops, Some(catalog));
    (allowed.allows("ipv6_rule"), allowed.allows("ipv6_binding"))
}

/// The word for a binding direction.
pub(crate) fn direction_text(locale: Locale, direction: AclDirection) -> String {
    tr(
        locale,
        match direction {
            AclDirection::In => keys::WEB_FIREWALL_DIRECTION_IN,
            AclDirection::Out | _ => keys::WEB_FIREWALL_DIRECTION_OUT,
        },
        None,
    )
}

/// The view switch on `router`, `shown` current.
fn views(router: &str, shown: Spot) -> Vec<TabLink> {
    vec![
        view(
            format!("/ui/r/{router}/firewall/ipv6"),
            keys::WEB_FIREWALL_LISTS,
            shown == Spot::Rules,
        ),
        view(
            format!("/ui/r/{router}/firewall/ipv6/bindings"),
            keys::WEB_FIREWALL_BINDINGS,
            shown == Spot::Bindings,
        ),
        view(
            format!("/ui/r/{router}/firewall/ipv6/upnp"),
            keys::WEB_FIREWALL_IPV6_UPNP,
            shown == Spot::Upnp,
        ),
        view(
            format!("/ui/r/{router}/firewall"),
            keys::WEB_FIREWALL_IPV4_PAGE,
            false,
        ),
    ]
}

/// `GET /ui/r/{router}/firewall/ipv6`: the rules.
// NOT cancel-safe: it only reads router state to render the region, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn rules(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<TableQuery>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    show(
        &state,
        (&router, &query),
        (&headers, &current, &user),
        Spot::Rules,
    )
    .await
}

/// `GET /ui/r/{router}/firewall/ipv6/bindings`: the lists applied to interfaces.
// NOT cancel-safe: it only reads router state to render the region, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn bindings(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<TableQuery>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    show(
        &state,
        (&router, &query),
        (&headers, &current, &user),
        Spot::Bindings,
    )
    .await
}

/// `GET /ui/r/{router}/firewall/ipv6/upnp`: the pinholes UPnP clients opened.
// NOT cancel-safe: it only reads router state to render the region, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn upnp(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<TableQuery>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    show(
        &state,
        (&router, &query),
        (&headers, &current, &user),
        Spot::Upnp,
    )
    .await
}

/// The page of `spot`.
// NOT cancel-safe: it only reads router state to render the region, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
async fn show(
    state: &WebState,
    (router, query): (&str, &TableQuery),
    (headers, current, user): (&HeaderMap, &CurrentSession, &CurrentUser),
    spot: Spot,
) -> Response {
    let visit = Visit::new(headers, current, user);
    let (shell, reading) = match visit.open(state, router, Tab::Firewall).await {
        Ok(found) => found,
        Err(answer) => return answer.into_response(),
    };
    let locale = shell.locale();
    let mut frame = Frame::new(shell, router, Tab::Firewall)
        .with_views(keys::WEB_FIREWALL_VIEWS, views(router, spot));
    let region = match reading {
        Ok((facts, domain)) => {
            let (rules_allowed, bind_allowed) = controls(user, router, facts.catalog());
            match spot {
                Spot::Rules if rules_allowed => {
                    frame = frame.with_add(
                        format!("/ui/r/{router}/firewall/ipv6/rule/new"),
                        keys::WEB_FIREWALL_IPV6_RULE_ADD,
                    );
                }
                Spot::Bindings if bind_allowed => {
                    frame = frame.with_add(
                        format!("/ui/r/{router}/firewall/ipv6/bind"),
                        keys::WEB_FIREWALL_IPV6_BIND_ADD,
                    );
                }
                Spot::Rules | Spot::Bindings | Spot::Upnp => {}
            }
            let allowed =
                rules_allowed && spot == Spot::Rules || bind_allowed && spot == Spot::Bindings;
            region_of(&domain, spot, (router, query), (allowed, locale), false).await
        }
        Err(problem) => Err(problem),
    };
    frame.show(region)
}

/// The region of `spot` read back for the page of `headers`, out of band.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn refreshed(
    domain: &RouterCtx,
    (router, query): (&str, &TableQuery),
    (spot, user): (Spot, &CurrentUser),
    locale: Locale,
) -> Option<Rendered> {
    let (rules_allowed, bind_allowed) = controls(user, router, &domain.catalog);
    let allowed = match spot {
        Spot::Rules => rules_allowed,
        Spot::Bindings => bind_allowed,
        Spot::Upnp => false,
    };
    region_of(domain, spot, (router, query), (allowed, locale), true)
        .await
        .ok()
        .flatten()
}

/// The rendered region of `spot`.
///
/// # Errors
///
/// Returns why the router did not answer.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
async fn region_of(
    domain: &RouterCtx,
    spot: Spot,
    (router, query): (&str, &TableQuery),
    (removable, locale): (bool, Locale),
    oob: bool,
) -> Result<Option<Rendered>, ReadProblem> {
    let missing = match spot {
        Spot::Rules | Spot::Bindings if !firewall_read::ipv6_available(domain) => {
            Some(keys::WEB_FIREWALL_IPV6_MISSING)
        }
        Spot::Upnp if domain.catalog.lookup("show upnp pinhole").is_none() => {
            Some(keys::WEB_FIREWALL_IPV6_UPNP_MISSING)
        }
        Spot::Rules | Spot::Bindings | Spot::Upnp => None,
    };
    if let Some(key) = missing {
        return Ok(rendered(&NoteRegion::new(locale, tr(locale, key, None))));
    }
    let grid = match spot {
        Spot::Rules => rules_grid(domain, (router, query), (removable, locale)).await?,
        Spot::Bindings => bindings_grid(domain, (router, query), (removable, locale)).await?,
        Spot::Upnp => upnp_grid(domain, (router, query), locale).await?,
    };
    Ok(rendered(&if oob { grid.out_of_band() } else { grid }))
}
