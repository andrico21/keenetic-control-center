//! The dynamic DNS profiles table: one row per profile, with Edit and Remove where the role
//! may change them.

use kcc_i18n::{bundle::tr, keys};

use super::{
    ddns::Entry,
    tables::{Viewer, headed, name_cell, said},
};
use crate::{
    page_kit::request::with_query,
    table::{
        acts::Act,
        cells::{Cell, Layout, Pill},
        rows::Table,
        view::TableView,
    },
};

/// The profiles of `table`, with Edit where the role may change a profile (`edit`) and Remove
/// where it may remove one (`remove`).
pub(super) fn profiles(
    table: &Table<Entry>,
    (edit, remove): (bool, bool),
    (router, locale): Viewer<'_>,
) -> TableView {
    let columns = [
        ("name", keys::WEB_DDNS_NAME),
        ("service", keys::WEB_DDNS_SERVICE),
        ("domain", keys::WEB_DDNS_DOMAIN),
        ("username", keys::WEB_DDNS_USERNAME),
        ("password", keys::WEB_DDNS_PASSWORD),
        ("state", keys::WEB_DDNS_STATE),
    ];
    let mut view = headed(
        (table, keys::WEB_DDNS_EMPTY),
        &columns,
        (edit || remove, locale),
    );
    for (index, row) in table.rows().iter().enumerate() {
        let id = format!("ddns-{}", index.saturating_add(1));
        let profile = row.profile();
        let password = said(
            locale,
            if profile.password_set {
                keys::WEB_INTERNET_SET
            } else {
                keys::WEB_INTERNET_NOT_SET
            },
        );
        let state = match row.status() {
            Some(status) => Cell::reported(
                locale,
                Some(row.message().map_or_else(
                    || status.to_owned(),
                    |message| format!("{status}: {message}"),
                )),
            ),
            None if profile.service.is_none() => {
                Cell::pill(locale, Pill::Off, keys::WEB_DDNS_NOT_UPDATED)
            }
            None => Cell::missing(locale, keys::WEB_KIT_NOT_REPORTED),
        };
        let mut cells = vec![
            name_cell(&profile.name, id.clone(), None),
            Cell::reported(locale, profile.service.clone()),
            Cell::reported(locale, profile.domain.clone()),
            Cell::reported(locale, profile.username.clone()),
            Cell::reported(locale, Some(password)),
            state,
        ];
        let mut acts = Vec::new();
        if edit {
            let href = with_query(
                &format!("/ui/r/{router}/system/ddns/edit"),
                &[("name", &profile.name)],
            );
            acts.push(Act::open(locale, keys::COMMON_EDIT, href));
        }
        if remove {
            let href = with_query(
                &format!("/ui/r/{router}/system/ddns/remove"),
                &[("name", &profile.name)],
            );
            acts.push(Act::opens(tr(locale, keys::WEB_ROUTING_REMOVE, None), href).danger());
        }
        if !acts.is_empty() {
            cells.push(Cell::acts(Layout::Inline, acts, id));
        }
        view = view.row(cells);
    }
    view
}
