//! The static records, domain lists and routes tabs: every entry the router lists, with
//! Remove on each record, list, list entry and route for a role that may change it.

use kcc_domain::{
    DomainError,
    dns::configured::{FqdnList, ListRoute},
};
use kcc_i18n::{bundle::MessageKey, keys, locale::Locale};
use url::form_urlencoded;

use super::{
    dns_entry_target::Target,
    dns_read::DnsState,
    dns_tabs::dialog,
    flow::Viewer,
    listing::{Line, Listing, table_view},
    region::Region,
};
use crate::{
    page_kit::{read_failure::domain_problem, request::with_query},
    table::{
        Direction, Sort,
        acts::Act,
        cells::{Cell, Ordered},
        piece::Piece,
        rows::Table,
    },
};

/// The static records table.
#[derive(Debug, Clone, Copy)]
struct Records;

/// The domain lists table.
#[derive(Debug, Clone, Copy)]
struct Lists;

/// The routes table.
#[derive(Debug, Clone, Copy)]
struct Routes;

impl Listing for Records {
    const COLUMNS: &'static [&'static str] = &["domain", "address"];
    const LABELS: &'static [MessageKey] = &[keys::WEB_DNS_DOMAIN, keys::WEB_DNS_ADDRESS];
    const DEFAULT: Sort = Sort::new("domain", Direction::Ascending);

    fn name(&self) -> MessageKey {
        keys::WEB_DNS_TAB_RECORDS
    }

    fn empty(&self) -> MessageKey {
        keys::WEB_DNS_RECORDS_EMPTY
    }
}

impl Listing for Lists {
    const COLUMNS: &'static [&'static str] = &["name", "description", "include", "exclude"];
    const LABELS: &'static [MessageKey] = &[
        keys::WEB_DNS_LIST,
        keys::WEB_DNS_DESCRIPTION,
        keys::WEB_DNS_INCLUDED,
        keys::WEB_DNS_EXCLUDED,
    ];
    const DEFAULT: Sort = Sort::new("name", Direction::Ascending);

    fn name(&self) -> MessageKey {
        keys::WEB_DNS_TAB_LISTS
    }

    fn empty(&self) -> MessageKey {
        keys::WEB_DNS_LISTS_EMPTY
    }
}

impl Listing for Routes {
    const COLUMNS: &'static [&'static str] = &["list", "interface", "gateway", "options"];
    const LABELS: &'static [MessageKey] = &[
        keys::WEB_DNS_LIST,
        keys::WEB_DNS_INTERFACE,
        keys::WEB_DNS_GATEWAY,
        keys::WEB_DNS_OPTIONS,
    ];
    const DEFAULT: Sort = Sort::new("list", Direction::Ascending);

    fn name(&self) -> MessageKey {
        keys::WEB_DNS_TAB_ROUTES
    }

    fn empty(&self) -> MessageKey {
        keys::WEB_DNS_ROUTES_EMPTY
    }
}

/// The Remove action of `target` on the page of `viewer`.
fn remove(viewer: &Viewer, target: &Target) -> Act {
    let path = format!("dns/remove/{}", target.slug());
    let (label, _, _) = target.texts();
    Act::open(
        viewer.locale(),
        label,
        viewer.href(&with_query(&path, &target.pairs())),
    )
    .danger()
}

/// The text `value`, or "none".
fn optional(locale: Locale, value: Option<&str>) -> Cell {
    value.map_or_else(
        || Cell::missing(locale, keys::WEB_DNS_NONE),
        |text| Cell::code(text.to_owned()),
    )
}

/// What a tab shows when the router's rows of its family do not decode: the unread
/// region, and no action.
fn unread(viewer: &Viewer, error: &DomainError) -> (Region, Vec<Act>) {
    (
        Region::unread(viewer.locale(), &domain_problem(error)),
        Vec::new(),
    )
}

/// The static records tab: each record with Remove.
pub(super) fn records(state: &DnsState, viewer: &Viewer) -> (Region, Vec<Act>) {
    let rows = match state.records() {
        Ok(rows) => rows,
        Err(error) => return unread(viewer, &error),
    };
    let locale = viewer.locale();
    let removes = viewer.allows("static_host");
    let lines = rows
        .iter()
        .map(|record| {
            let line = Line::new(vec![
                Cell::code(record.domain.clone()),
                Cell::code(record.address.clone()),
            ]);
            let target = Target::Record {
                domain: record.domain.clone(),
                address: record.address.clone(),
            };
            if removes {
                line.with(remove(viewer, &target))
            } else {
                line
            }
        })
        .collect();
    let table = Table::new(lines, viewer.query(), viewer.href("dns/records"));
    let actions = removes
        .then(|| dialog(viewer, keys::WEB_DNS_RECORD_ADD, "record"))
        .into_iter()
        .collect();
    let region = Region::new(locale).table(table_view(&Records, &table, locale));
    (region, actions)
}

/// The domains of `list` that are excluded or not, each with Remove when `edits`.
fn entries(viewer: &Viewer, (list, row): (&FqdnList, usize), excluded: bool, edits: bool) -> Cell {
    let domains = if excluded {
        &list.exclude
    } else {
        &list.include
    };
    if domains.is_empty() {
        return Cell::missing(viewer.locale(), keys::WEB_DNS_NONE);
    }
    let kind = if excluded { "exclude" } else { "include" };
    let items = domains
        .iter()
        .enumerate()
        .map(|(index, domain)| {
            let id = format!("dns-list-{row}-{kind}-{}", index.saturating_add(1));
            let target = Target::Entry {
                list: list.name.clone(),
                excluded,
                domain: domain.clone(),
            };
            let acts = if edits {
                vec![remove(viewer, &target)]
            } else {
                Vec::new()
            };
            let piece = Piece::element("code", domain.clone()).attr("id", id.clone());
            (piece, acts, format!("dns-list-{row} {id}"))
        })
        .collect();
    Cell::ordered(Ordered::new(
        ("routing-permits", "routing-permits__item"),
        items,
    ))
}

/// The domain lists tab: each list with its entries, Add domain, Remove list, and Remove
/// on each entry.
pub(super) fn lists(state: &DnsState, viewer: &Viewer) -> (Region, Vec<Act>) {
    let rows = match state.lists() {
        Ok(rows) => rows,
        Err(error) => return unread(viewer, &error),
    };
    let locale = viewer.locale();
    let edits = viewer.allows("fqdn_group");
    let lines = rows
        .iter()
        .enumerate()
        .map(|(row, list)| {
            let line = Line::new(vec![
                Cell::code(list.name.clone()).attr("id", format!("dns-list-{row}")),
                list.description
                    .clone()
                    .map_or_else(|| Cell::missing(locale, keys::WEB_DNS_NONE), Cell::text),
                entries(viewer, (list, row), false, edits),
                entries(viewer, (list, row), true, edits),
            ]);
            if edits {
                let query = form_urlencoded::Serializer::new(String::new())
                    .append_pair("list", &list.name)
                    .finish();
                let href = viewer.href(&format!("dns/form/entry?{query}"));
                let whole = Target::List {
                    list: list.name.clone(),
                };
                line.with(Act::open(locale, keys::WEB_DNS_ENTRY_ADD, href))
                    .with(remove(viewer, &whole))
            } else {
                line
            }
        })
        .collect();
    let table = Table::new(lines, viewer.query(), viewer.href("dns/lists"));
    let actions = edits
        .then(|| dialog(viewer, keys::WEB_DNS_LIST_ADD, "list"))
        .into_iter()
        .collect();
    let region = Region::new(locale).table(table_view(&Lists, &table, locale));
    (region, actions)
}

/// The `auto` and `reject` words of `route`, or none.
fn flags(route: &ListRoute) -> Option<String> {
    let words: Vec<&str> = [(route.auto, "auto"), (route.reject, "reject")]
        .into_iter()
        .filter_map(|(set, word)| set.then_some(word))
        .collect();
    (!words.is_empty()).then(|| words.join(" "))
}

/// The routes tab: each route with Remove when it names an interface; Add route needs a
/// domain list to route.
pub(super) fn routes(state: &DnsState, viewer: &Viewer) -> (Region, Vec<Act>) {
    let (rows, lists) = match (state.routes(), state.lists()) {
        (Ok(rows), Ok(lists)) => (rows, lists),
        (Err(error), _) | (_, Err(error)) => return unread(viewer, &error),
    };
    let locale = viewer.locale();
    let removes = viewer.allows("route");
    let lines = rows
        .iter()
        .map(|route| {
            let line = Line::new(vec![
                Cell::code(route.group.clone()),
                optional(locale, route.interface.as_deref()),
                optional(locale, route.gateway.as_deref()),
                optional(locale, flags(route).as_deref()),
            ]);
            match (&route.interface, removes) {
                (Some(interface), true) => line.with(remove(
                    viewer,
                    &Target::Route {
                        list: route.group.clone(),
                        interface: interface.clone(),
                    },
                )),
                _ => line,
            }
        })
        .collect();
    let table = Table::new(lines, viewer.query(), viewer.href("dns/routes"));
    let actions = (removes && !lists.is_empty())
        .then(|| dialog(viewer, keys::WEB_DNS_ROUTE_ADD, "route"))
        .into_iter()
        .collect();
    let region = Region::new(locale).table(table_view(&Routes, &table, locale));
    (region, actions)
}
