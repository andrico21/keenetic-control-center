//! The incoming call filter of a SIP line on the phone lines page: each list the router has, its
//! numbers, and the buttons that add, edit and remove one.

use kcc_domain::nvox::{
    call_filter::{self, FilterList},
    configured::Item,
};
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use super::{
    op::Op,
    view::{Action, open},
};
use crate::page_kit::gate::Controls;

/// One number of a list of an incoming call filter, with the buttons the role may use.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the view is private to the phone pages; the region and the tables read its members"
)]
pub(super) struct NumberView {
    /// The number.
    pub(super) number: String,
    /// The buttons: edit and remove.
    pub(super) actions: Vec<Action>,
}

/// One list of an incoming call filter.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the view is private to the phone pages; the region and the tables read its members"
)]
pub(super) struct ListView {
    /// The list's name.
    pub(super) title: String,
    /// Its numbers.
    pub(super) numbers: Vec<NumberView>,
    /// The address of the dialog that adds a number, when the role may.
    pub(super) add: Option<Action>,
    /// What the list says when the router holds a text kcc cannot read, empty otherwise.
    pub(super) note: String,
}

/// The incoming call filter of a SIP line.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the view is private to the phone pages; the region and the tables read its members"
)]
pub(super) struct FilterView {
    /// The section's heading.
    pub(super) title: String,
    /// What the section says about the router, empty when it has the filter.
    pub(super) note: String,
    /// The lists the router has.
    pub(super) lists: Vec<ListView>,
}

/// The incoming call filter of the SIP line `item`: each list the router has, with the buttons the
/// role may use.
pub(super) fn filter_view(
    (locale, router, page): (Locale, &str, &str),
    (controls, catalog): (&Controls, &kcc_catalog::Catalog),
    item: &Item,
) -> FilterView {
    let line = call_filter::of_line(item);
    let action = |op: Op, label, list: FilterList, number: Option<&str>| Action {
        href: open(
            router,
            op,
            &[
                ("key", list.word()),
                ("item", item.id.as_str()),
                ("page", page),
            ]
            .into_iter()
            .chain(number.map(|text| ("number", text)))
            .collect::<Vec<_>>(),
        ),
        label: tr(locale, label, None),
    };
    let lists: Vec<ListView> = FilterList::ALL
        .into_iter()
        .filter(|list| list.offered(catalog))
        .map(|list| {
            let filter = line.list(list);
            ListView {
                note: if filter.unreadable {
                    tr(locale, keys::WEB_NVOX_FILTER_UNREADABLE, None)
                } else {
                    String::new()
                },
                title: tr(locale, list.label(), None),
                numbers: filter
                    .numbers
                    .iter()
                    .map(|number| NumberView {
                        number: number.clone(),
                        actions: [
                            (
                                controls.allows("filter_edit"),
                                Op::FilterEdit,
                                keys::WEB_NVOX_FILTER_EDIT,
                            ),
                            (
                                controls.allows("filter_remove"),
                                Op::FilterRemove,
                                keys::WEB_OPTIONS_REMOVE,
                            ),
                        ]
                        .into_iter()
                        .filter(|(may, _, _)| *may)
                        .map(|(_, op, label)| action(op, label, list, Some(number)))
                        .collect(),
                    })
                    .collect(),
                add: controls
                    .allows("filter_add")
                    .then(|| action(Op::FilterAdd, keys::WEB_NVOX_FILTER_ADD, list, None)),
            }
        })
        .collect();
    FilterView {
        title: tr(locale, keys::WEB_NVOX_FILTER_TITLE, None),
        note: if lists.is_empty() {
            tr(locale, keys::WEB_NVOX_FILTER_UNAVAILABLE, None)
        } else {
            tr(locale, keys::WEB_NVOX_FILTER_TEXT, None)
        },
        lists,
    }
}
