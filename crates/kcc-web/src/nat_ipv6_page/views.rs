//! The IPv6 pinhole table.

use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse as _, Response},
};
use kcc_catalog::Catalog;
use kcc_domain::{
    RouterCtx,
    nat::{
        descriptor::DESCRIPTOR,
        pinhole::{model::Pinhole, read},
    },
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use crate::{
    WebState,
    authz::{CurrentSession, CurrentUser},
    firewall_ipv6_page::grid::{GridLayout, GridRow, region},
    markup::Rendered,
    nat_page::views::{View, views as nat_views},
    page_kit::{
        gate::Controls,
        read_failure::{ReadProblem, domain_problem},
        request::{rendered, with_query},
    },
    routing_page::frame::{Frame, Tab, Visit},
    table::rows::TableQuery,
};

/// Whether `user` may add and remove pinholes on `router` with `catalog`.
pub(crate) fn allows(user: &CurrentUser, router: &str, catalog: &Catalog) -> bool {
    Controls::new(user.role(), router)
        .with_operations(DESCRIPTOR.write_ops, Some(catalog))
        .allows("ipv6_pinhole")
}

/// `GET /ui/r/{router}/nat/ipv6`: the pinholes.
// NOT cancel-safe: it only reads router state to render the region, but it may sign in first, and a
// sign-in dropped mid-way can leave an orphaned router session.
pub(crate) async fn pinholes(
    State(state): State<WebState>,
    Path(router): Path<String>,
    Query(query): Query<TableQuery>,
    headers: HeaderMap,
    current: CurrentSession,
    user: CurrentUser,
) -> Response {
    let visit = Visit::new(&headers, &current, &user);
    let (shell, reading) = match visit.open(&state, &router, Tab::Nat).await {
        Ok(found) => found,
        Err(answer) => return answer.into_response(),
    };
    let locale = shell.locale();
    let mut frame = Frame::new(shell, &router, Tab::Nat)
        .with_views(keys::WEB_NAT_VIEWS, nat_views(&router, View::Ipv6));
    let region = match reading {
        Ok((facts, domain)) => {
            let allowed = allows(&user, &router, facts.catalog());
            if allowed {
                frame = frame.with_add(
                    format!("/ui/r/{router}/nat/ipv6/new"),
                    keys::WEB_NAT_IPV6_ADD,
                );
            }
            pinholes_region(&domain, (&router, &query), (allowed, locale), false).await
        }
        Err(problem) => Err(problem),
    };
    frame.show(region)
}

/// The pinhole region on `router` for `query` in `locale`, with Remove when `removable`, out of
/// band when `oob`.
///
/// # Errors
///
/// Returns why the router did not answer.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(crate) async fn pinholes_region(
    domain: &RouterCtx,
    (router, query): (&str, &TableQuery),
    (removable, locale): (bool, Locale),
    oob: bool,
) -> Result<Option<Rendered>, ReadProblem> {
    let found = read::rows(domain).await.map_err(|error| {
        tracing::warn!(%error, "IPv6 pinhole page: read failed");
        domain_problem(&error)
    })?;
    let rows = found
        .iter()
        .map(|row| {
            let (protocol, interface, ports) = row.pinhole.as_ref().map_or_else(
                || (String::new(), String::new(), String::new()),
                |pinhole| {
                    let ports = match (pinhole.port, pinhole.end_port) {
                        (Some(first), Some(last)) => format!("{first}-{last}"),
                        (Some(first), None) => first.to_string(),
                        (None, _) => tr(locale, keys::WEB_NAT_ANY, None),
                    };
                    (
                        pinhole.protocol.map_or_else(
                            || tr(locale, keys::WEB_NAT_ANY, None),
                            |kind| kind.name().to_owned(),
                        ),
                        pinhole.interface.clone().unwrap_or_default(),
                        ports,
                    )
                },
            );
            let mac = row.pinhole.as_ref().map(|pinhole| pinhole.mac.clone());
            let remove = row.pinhole.as_ref().map(|pinhole| {
                let pairs = pairs(pinhole);
                let borrowed: Vec<(&str, &str)> = pairs
                    .iter()
                    .map(|(name, value)| (*name, value.as_str()))
                    .collect();
                with_query(&format!("/ui/r/{router}/nat/ipv6/remove"), &borrowed)
            });
            let state = if row.disabled {
                keys::COMMON_DISABLED
            } else {
                keys::COMMON_ENABLED
            };
            GridRow::new(
                vec![
                    mac.unwrap_or_else(|| row.words.join(" ")),
                    protocol,
                    interface,
                    ports,
                    tr(locale, state, None),
                ],
                remove,
            )
        })
        .collect();
    let layout = GridLayout::new(
        &[
            keys::WEB_NAT_IPV6_COL_HOST,
            keys::WEB_ROUTING_COL_PROTOCOL,
            keys::WEB_NAT_COL_INTERFACE,
            keys::WEB_NAT_COL_PORTS,
            keys::WEB_NAT_COL_STATUS,
        ],
        keys::WEB_NAT_IPV6_EMPTY,
        format!("/ui/r/{router}/nat/ipv6"),
    );
    let grid = region((rows, query), layout, (removable, locale));
    Ok(rendered(&if oob { grid.out_of_band() } else { grid }))
}

/// The query pairs that name `pinhole` in a removal address.
pub(crate) fn pairs(pinhole: &Pinhole) -> Vec<(&'static str, String)> {
    let mut found = vec![("mac", pinhole.mac.clone())];
    if let Some(protocol) = pinhole.protocol {
        found.push(("protocol", protocol.name().to_owned()));
    }
    if let Some(interface) = &pinhole.interface {
        found.push(("interface", interface.clone()));
    }
    if let Some(port) = pinhole.port {
        found.push(("port", port.to_string()));
    }
    if let Some(end) = pinhole.end_port {
        found.push(("end", end.to_string()));
    }
    found
}
