//! The pieces the phone station and phone lines regions show: a panel for each item of a scope, its
//! options by group, and the live tables the router reports.

use fluent_bundle::FluentArgs;
use kcc_domain::nvox::{
    self,
    configured::{Configuration, Held, Item},
    rows::Row,
    scope::Scope,
    spec::Spec,
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{
    filter::{FilterView, filter_view},
    op::Op,
};
use crate::page_kit::{gate::Controls, request::with_query};

/// One button of a row: where its dialog is and what it says.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the view is private to the phone pages; the region and the tables read its members"
)]
pub(super) struct Action {
    /// The dialog's address.
    pub(super) href: String,
    /// The button's label.
    pub(super) label: String,
}

/// One option of a panel.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the view is private to the phone pages; the region and the tables read its members"
)]
pub(super) struct RowView {
    /// The option's command words.
    pub(super) name: String,
    /// What it is set to, in words; a credential only as set or not set.
    pub(super) value: String,
    /// The buttons the role may use.
    pub(super) actions: Vec<Action>,
    /// Why the option cannot be changed, empty when it can.
    pub(super) note: String,
}

/// The options of one group of a panel.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the view is private to the phone pages; the region and the tables read its members"
)]
pub(super) struct GroupView {
    /// The group's heading.
    pub(super) title: String,
    /// Its options.
    pub(super) rows: Vec<RowView>,
}

/// One item of a scope.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the view is private to the phone pages; the region and the tables read its members"
)]
pub(super) struct Panel {
    /// The panel's heading.
    pub(super) title: String,
    /// The removal dialog's address, for a SIP line the role may remove.
    pub(super) remove: Option<String>,
    /// The groups of options.
    pub(super) groups: Vec<GroupView>,
    /// The incoming call filter, for a SIP line.
    pub(super) filter: Option<FilterView>,
}

/// A live table the router reports: its members as columns.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the view is private to the phone pages; the region and the tables read its members"
)]
pub(super) struct LiveTable {
    /// The table's heading.
    pub(super) title: String,
    /// The members the rows have, in order.
    pub(super) columns: Vec<String>,
    /// The rows, each a text for every column.
    pub(super) rows: Vec<Vec<String>>,
}

/// The state of the telephony service.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the view is private to the phone pages; the region and the tables read its members"
)]
pub(super) struct Service {
    /// The state, as text.
    pub(super) state: String,
    /// The lines of detail.
    pub(super) details: Vec<String>,
}

/// The address of the dialog of `op` on `router`, naming its option, item and page by `pairs`.
pub(super) fn open(router: &str, op: Op, pairs: &[(&str, &str)]) -> String {
    with_query(&format!("/ui/r/{router}/nvox/{}", op.slug()), pairs)
}

/// What an option is set to, in words.
fn value_text(locale: Locale, spec: &Spec, held: Option<&Held>) -> String {
    let say = |key| tr(locale, key, None);
    let set = held.is_some_and(Held::is_set);
    match (spec.is_secret(), spec.is_switch()) {
        (true, _) => say(if set {
            keys::WEB_NVOX_VALUE_SET
        } else {
            keys::WEB_NVOX_VALUE_NOT_SET
        }),
        (false, true) => say(if set {
            keys::WEB_NVOX_VALUE_ON
        } else {
            keys::WEB_NVOX_VALUE_OFF
        }),
        (false, false) => held
            .and_then(Held::words)
            .unwrap_or_else(|| say(keys::WEB_NVOX_VALUE_NOT_SET)),
    }
}

/// The view of the option `spec` of the item `item` for `router`, on the page `page`.
fn row_view(
    (locale, router, page): (Locale, &str, &str),
    (controls, catalog): (&Controls, &kcc_catalog::Catalog),
    spec: &Spec,
    (item, held): (Option<&str>, Option<&Held>),
) -> RowView {
    let key = spec.key();
    let mut pairs = vec![("key", key.as_str()), ("page", page)];
    pairs.extend(item.map(|id| ("item", id)));
    let may = controls.allows("option");
    let mut actions = Vec::new();
    let on = spec.is_switch() && held.is_some_and(Held::is_set);
    if may && spec.can_set(catalog) && !on {
        let label = if spec.is_switch() {
            keys::WEB_NVOX_SWITCH_ON
        } else {
            keys::WEB_NVOX_CHANGE
        };
        actions.push(Action {
            href: open(router, Op::Set, &pairs),
            label: tr(locale, label, None),
        });
    }
    if may && spec.can_reset(catalog) && held.is_some_and(Held::is_set) {
        let label = if spec.is_switch() {
            keys::WEB_NVOX_SWITCH_OFF
        } else {
            keys::WEB_NVOX_RESET
        };
        actions.push(Action {
            href: open(router, Op::Reset, &pairs),
            label: tr(locale, label, None),
        });
    }
    let note = if !spec.can_set(catalog) && !spec.can_reset(catalog) {
        tr(locale, keys::WEB_NVOX_READ_ONLY, None)
    } else {
        String::new()
    };
    RowView {
        name: spec.name(),
        value: value_text(locale, spec, held),
        actions,
        note,
    }
}

/// The panel of the scope `scope`, for `item` when the scope names one.
pub(super) fn panel(
    context: (Locale, &str, &str),
    (controls, catalog): (&Controls, &kcc_catalog::Catalog),
    held: &Configuration,
    (scope, item): (Scope, Option<&Item>),
) -> Panel {
    let (locale, router, page) = context;
    let mut args = FluentArgs::new();
    args.set("id", item.map_or_default(|found| found.id.clone()));
    let mut groups: Vec<GroupView> = Vec::new();
    for spec in nvox::spec::all().filter(|spec| spec.scope == scope && spec.offered(catalog)) {
        let row = row_view(
            context,
            (controls, catalog),
            spec,
            (item.map(|found| found.id.as_str()), held.held(spec, item)),
        );
        match groups.last_mut() {
            Some(last) if last.title == tr(locale, spec.group.heading(), None) => {
                last.rows.push(row);
            }
            Some(_) | None => groups.push(GroupView {
                title: tr(locale, spec.group.heading(), None),
                rows: vec![row],
            }),
        }
    }
    let remove = (scope == Scope::Sip && controls.allows("line_remove"))
        .then(|| {
            item.map(|found| {
                open(
                    router,
                    Op::LineRemove,
                    &[("item", found.id.as_str()), ("page", page)],
                )
            })
        })
        .flatten();
    let filter = item
        .filter(|_| scope == Scope::Sip)
        .map(|found| filter_view(context, (controls, catalog), found));
    Panel {
        title: tr(locale, scope.heading(), Some(&args)),
        remove,
        groups,
        filter,
    }
}

/// A live table as columns and rows of text.
pub(super) fn live_table(title: String, rows: &[Row]) -> Option<LiveTable> {
    if rows.is_empty() {
        return None;
    }
    let mut columns: Vec<String> = rows
        .iter()
        .flat_map(|row| row.members.keys().cloned())
        .collect();
    columns.sort();
    columns.dedup();
    columns.truncate(8);
    let cells = rows
        .iter()
        .map(|row| {
            columns
                .iter()
                .map(|name| row.members.get(name).cloned().unwrap_or_default())
                .collect()
        })
        .collect();
    Some(LiveTable {
        title,
        columns,
        rows: cells,
    })
}
