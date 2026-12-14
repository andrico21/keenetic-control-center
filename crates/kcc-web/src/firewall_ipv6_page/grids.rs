//! The tables of the IPv6 firewall views: the rules, the applied lists and the UPnP pinholes.

use kcc_domain::{
    DomainError, RouterCtx,
    firewall::{
        ipv6::{model::Rule, read},
        upnp_pinhole,
    },
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{
    grid::{GridLayout, GridRow, Region, region},
    views::direction_text,
};
use crate::{
    page_kit::{
        read_failure::{ReadProblem, domain_problem},
        request::with_query,
    },
    table::rows::TableQuery,
};

/// The rules of every IPv6 list.
///
/// # Errors
///
/// Returns why the router did not answer.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn rules_grid(
    domain: &RouterCtx,
    (router, query): (&str, &TableQuery),
    (removable, locale): (bool, Locale),
) -> Result<Region, ReadProblem> {
    let listing = read::listing(domain)
        .await
        .map_err(|error| unreadable(&error))?;
    let mut rows = Vec::new();
    for list in listing.lists() {
        for entry in list.entries() {
            let words = entry.rule().words();
            let remove = Rule::from_words(words).map(|_rule| {
                with_query(
                    &format!("/ui/r/{router}/firewall/ipv6/rule/remove"),
                    &[("list", list.name()), ("rule", &words.join(" "))],
                )
            });
            let state = if entry.disabled() {
                keys::COMMON_DISABLED
            } else {
                keys::COMMON_ENABLED
            };
            rows.push(GridRow::new(
                vec![
                    list.name().to_owned(),
                    entry.position().to_string(),
                    words.join(" "),
                    tr(locale, state, None),
                ],
                remove,
            ));
        }
    }
    let layout = GridLayout::new(
        &[
            keys::WEB_FIREWALL_COL_LIST,
            keys::WEB_FIREWALL_COL_POSITION,
            keys::WEB_FIREWALL_IPV6_COL_RULE,
            keys::WEB_NAT_COL_STATUS,
        ],
        keys::WEB_FIREWALL_IPV6_EMPTY,
        format!("/ui/r/{router}/firewall/ipv6"),
    );
    Ok(region((rows, query), layout, (removable, locale)))
}

/// The lists applied to interfaces.
///
/// # Errors
///
/// Returns why the router did not answer.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn bindings_grid(
    domain: &RouterCtx,
    (router, query): (&str, &TableQuery),
    (removable, locale): (bool, Locale),
) -> Result<Region, ReadProblem> {
    let listing = read::listing(domain)
        .await
        .map_err(|error| unreadable(&error))?;
    let rows = listing
        .bindings()
        .iter()
        .map(|binding| {
            let remove = with_query(
                &format!("/ui/r/{router}/firewall/ipv6/unbind"),
                &[
                    ("interface", binding.interface()),
                    ("list", binding.list()),
                    ("direction", binding.direction().name()),
                ],
            );
            GridRow::new(
                vec![
                    binding.interface().to_owned(),
                    binding.list().to_owned(),
                    direction_text(locale, binding.direction()),
                ],
                Some(remove),
            )
        })
        .collect();
    let layout = GridLayout::new(
        &[
            keys::WEB_ROUTING_COL_INTERFACE,
            keys::WEB_FIREWALL_COL_LIST,
            keys::WEB_FIREWALL_COL_DIRECTION,
        ],
        keys::WEB_FIREWALL_IPV6_BINDINGS_EMPTY,
        format!("/ui/r/{router}/firewall/ipv6/bindings"),
    );
    Ok(region((rows, query), layout, (removable, locale)))
}

/// The pinholes UPnP clients opened.
///
/// # Errors
///
/// Returns why the router did not answer.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, reads only.
pub(super) async fn upnp_grid(
    domain: &RouterCtx,
    (router, query): (&str, &TableQuery),
    locale: Locale,
) -> Result<Region, ReadProblem> {
    let pinholes = upnp_pinhole::read(domain)
        .await
        .map_err(|error| unreadable(&error))?;
    let text = |value: &Option<String>| value.clone().unwrap_or_default();
    let rows = pinholes
        .iter()
        .map(|pinhole| {
            GridRow::new(
                vec![
                    text(&pinhole.description),
                    text(&pinhole.protocol),
                    text(&pinhole.address),
                    pinhole.port.map_or_default(|port| port.to_string()),
                    text(&pinhole.interface),
                    text(&pinhole.policy),
                ],
                None,
            )
        })
        .collect();
    let layout = GridLayout::new(
        &[
            keys::WEB_ROUTING_COL_DESCRIPTION,
            keys::WEB_ROUTING_COL_PROTOCOL,
            keys::WEB_FIREWALL_IPV6_COL_ADDRESS,
            keys::WEB_FIREWALL_IPV6_COL_PORT,
            keys::WEB_ROUTING_COL_INTERFACE,
            keys::WEB_FIREWALL_IPV6_COL_POLICY,
        ],
        keys::WEB_FIREWALL_IPV6_UPNP_EMPTY,
        format!("/ui/r/{router}/firewall/ipv6/upnp"),
    )
    .with_note(tr(locale, keys::WEB_FIREWALL_IPV6_UPNP_TEXT, None));
    Ok(region((rows, query), layout, (false, locale)))
}

/// What the page says about a read that failed with `error`.
fn unreadable(error: &DomainError) -> ReadProblem {
    tracing::warn!(%error, "IPv6 firewall page: read failed");
    domain_problem(error)
}
