//! The tables of the capture page: the rules with Start, Reset and Edit where the role may
//! use them, and the Ethernet ports with the cable test.

use kcc_i18n::{keys, locale::Locale};

use super::{
    cable::Port,
    capture::Entry,
    tables::{name_cell, said},
};
use crate::{
    page_kit::request::with_query,
    table::{
        acts::Act,
        cells::{Cell, Layout, Pill},
        head::Head,
        piece::Piece,
        view::TableView,
    },
};

/// The most result rows a port's cell shows.
const SHOWN_ROWS: usize = 6;

/// The rules of `found`, with Start, Reset and Edit where the role may use them.
pub(super) fn rules(
    found: &[Entry],
    (start, reset, edit): (bool, bool, bool),
    (router, locale): (&str, Locale),
) -> TableView {
    let mut view = TableView::new("table").nested();
    if found.is_empty() {
        return view.blank("panel__note", said(locale, keys::WEB_CAPTURE_EMPTY));
    }
    for key in [
        keys::WEB_CAPTURE_INTERFACE,
        keys::WEB_CAPTURE_DIRECTION,
        keys::WEB_CAPTURE_TIMEOUT,
        keys::WEB_CAPTURE_SIZE,
        keys::WEB_CAPTURE_FILTER,
        keys::WEB_CAPTURE_DIRECTORY,
        keys::WEB_CAPTURE_STATE,
        keys::WEB_CAPTURE_FRAMES,
    ] {
        view = view.head(Head::plain(said(locale, key)));
    }
    let actions = start || reset || edit;
    if actions {
        view = view.head(Head::hidden(said(locale, keys::WEB_SYSTEM_ACTIONS)));
    }
    for (index, entry) in found.iter().enumerate() {
        let rule = entry.rule();
        let id = format!("capture-{}", index.saturating_add(1));
        let number = |value: Option<u64>| Cell::optional(value.map(|count| count.to_string()));
        let state = if entry.running() {
            Cell::pill(locale, Pill::On, keys::WEB_CAPTURE_RUNNING)
        } else {
            Cell::pill(locale, Pill::Off, keys::WEB_CAPTURE_STOPPED)
        };
        let mut cells = vec![
            name_cell(&rule.interface, id.clone(), None),
            Cell::optional(rule.direction.clone()),
            number(rule.timeout_ms).class("numeric"),
            number(rule.capture_size_kb).class("numeric"),
            Cell::optional(rule.filter.clone()),
            Cell::optional(rule.output_directory.clone()),
            state,
            number(entry.frames()).class("numeric"),
        ];
        if actions {
            let url = |slug: &str| {
                with_query(
                    &format!("/ui/r/{router}/system/capture/{slug}"),
                    &[("name", rule.interface.as_str())],
                )
            };
            let mut acts = Vec::new();
            if start && !entry.running() && rule.is_bounded() {
                acts.push(Act::sends(
                    said(locale, keys::WEB_CAPTURE_START),
                    url("start"),
                ));
            }
            if edit {
                acts.push(Act::open(locale, keys::COMMON_EDIT, url("rule")));
            }
            if reset {
                acts.push(Act::sends(said(locale, keys::WEB_CAPTURE_RESET), url("reset")).danger());
            }
            cells.push(Cell::acts(Layout::Wrapped("admin-actions"), acts, id));
        }
        view = view.row(cells);
    }
    view
}

/// The Ethernet ports, each with the rows of its last cable test and Test cable where the
/// role may run it.
pub(super) fn ports(found: &[Port], (test, router, locale): (bool, &str, Locale)) -> TableView {
    let mut view = TableView::new("table").nested();
    if found.is_empty() {
        return view.blank("panel__note", said(locale, keys::WEB_CABLE_EMPTY));
    }
    for key in [keys::WEB_CABLE_PORT, keys::WEB_CABLE_RESULT] {
        view = view.head(Head::plain(said(locale, key)));
    }
    if test {
        view = view.head(Head::hidden(said(locale, keys::WEB_SYSTEM_ACTIONS)));
    }
    for (index, port) in found.iter().enumerate() {
        let id = format!("port-{}", index.saturating_add(1));
        let result = match port.result() {
            Err(problem) => Cell::of(vec![Piece::text(problem.text(locale))]),
            Ok([]) => Cell::missing(locale, keys::WEB_KIT_NOT_REPORTED),
            Ok(rows) => Cell::of(
                rows.iter()
                    .take(SHOWN_ROWS)
                    .flat_map(|row| {
                        [
                            Piece::span("mono", row.key.clone()),
                            Piece::text(format!(": {}  ", row.value)),
                        ]
                    })
                    .collect(),
            ),
        };
        let mut cells = vec![name_cell(port.name(), id.clone(), None), result];
        if test {
            let href = with_query(
                &format!("/ui/r/{router}/system/cable/test"),
                &[("name", port.name())],
            );
            let acts = vec![Act::sends(said(locale, keys::WEB_CABLE_TEST), href)];
            cells.push(Cell::acts(Layout::Wrapped("admin-actions"), acts, id));
        }
        view = view.row(cells);
    }
    view
}
