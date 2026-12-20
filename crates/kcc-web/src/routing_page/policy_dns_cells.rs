//! The routes by domain list of a policy row, and the row menu's entry that adds one.

use fluent_bundle::FluentArgs;
use kcc_domain::policies::dns_route::model::PolicyDnsRoute;
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::policy_rows::Policy;
use crate::{
    page_kit::{gate::Controls, request::with_query},
    table::{
        acts::{Act, MenuItem},
        cells::{Cell, Layout, Ordered},
        piece::Piece,
    },
};

/// Whether the policies table has the routes-by-domain-list column: the router's catalog has
/// the command (the role may add them) or a policy already keeps one.
pub(super) fn shown(policies: &[Policy], controls: &Controls) -> bool {
    controls.allows("dns_route")
        || policies
            .iter()
            .any(|policy| !policy.dns_routes().is_empty())
}

/// The label of `route` in `locale`: its list, where it goes, and the flags it carries.
fn label(locale: Locale, route: &PolicyDnsRoute) -> String {
    let target = [route.gateway.as_deref(), route.interface.as_deref()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    let flags: String = [(route.auto, " auto"), (route.reject, " reject")]
        .into_iter()
        .filter_map(|(set, word)| set.then_some(word))
        .collect();
    let mut args = FluentArgs::new();
    args.set("name", route.group.clone());
    args.set("address", target);
    args.set("parts", flags);
    tr(locale, keys::WEB_ROUTING_DNS_ROUTE_LABEL, Some(&args))
}

/// The address of the removal of `route` from `policy`.
fn removal(router: &str, policy: &Policy, route: &PolicyDnsRoute) -> String {
    let mut pairs = vec![("name", policy.name()), ("group", route.group.as_str())];
    for (member, value) in [("gateway", &route.gateway), ("interface", &route.interface)] {
        if let Some(word) = value {
            pairs.push((member, word.as_str()));
        }
    }
    with_query(
        &format!("/ui/r/{router}/routing/policy/dns-route-remove"),
        &pairs,
    )
}

/// The routes cell of `policy`, row `item`: each route with Remove when `controls` allow it,
/// or that the policy has none or could not be read.
pub(super) fn cell(
    router: &str,
    (policy, item): (&Policy, usize),
    (controls, locale): (&Controls, Locale),
) -> Cell {
    let note = |key| {
        Cell::acts(
            Layout::Block,
            vec![Act::note(tr(locale, key, None))],
            String::new(),
        )
    };
    if !policy.readable() {
        return note(keys::WEB_KIT_UNREADABLE);
    }
    if policy.dns_routes().is_empty() {
        return note(keys::WEB_ROUTING_POLICY_NO_DNS_ROUTES);
    }
    let items = policy
        .dns_routes()
        .iter()
        .enumerate()
        .map(|(index, route)| {
            let id = format!("policy-{item}-dns-{}", index.saturating_add(1));
            let mut acts = Vec::new();
            if controls.allows("dns_route") {
                let href = removal(router, policy, route);
                acts.push(Act::sends(tr(locale, keys::WEB_ROUTING_REMOVE, None), href));
            }
            let piece = Piece::text(label(locale, route)).attr("id", id.clone());
            (piece, acts, format!("policy-{item} {id}"))
        })
        .collect();
    Cell::ordered(Ordered::new(
        ("routing-permits", "routing-permits__item"),
        items,
    ))
}

/// The menu entry that opens the Add DNS route dialog of `policy`.
pub(super) fn menu_item(router: &str, policy: &Policy, locale: Locale) -> MenuItem {
    let href = with_query(
        &format!("/ui/r/{router}/routing/policy/dns-route"),
        &[("name", policy.name())],
    );
    MenuItem::open(tr(locale, keys::WEB_ROUTING_POLICY_DNS_ROUTE, None), href)
}
