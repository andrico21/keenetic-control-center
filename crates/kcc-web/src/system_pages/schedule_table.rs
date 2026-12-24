//! The schedules table: each schedule with its configured actions, and the buttons the role
//! may use on it.

use kcc_domain::schedules::rows::ActionRow;
use kcc_i18n::{keys, locale::Locale};

use super::{
    schedules::Schedule,
    tables::{Viewer, headed, name_cell, said},
};
use crate::{
    page_kit::request::with_query,
    table::{
        acts::Act,
        cells::{Cell, Layout, Pill},
        head::Head,
        rows::Table,
        view::TableView,
    },
};

/// An action as the table writes it, in the router's words.
fn line(row: &ActionRow) -> String {
    format!(
        "{} {}:{:0>2} {}",
        row.action, row.hour, row.minute, row.days
    )
}

/// The schedules of `table` with the buttons the role may use.
///
/// `act` offers Add action and the removal of each action, `remove` the removal of the schedule.
/// An action the router writes in a form no removal names, such as a list of days, has no
/// Remove.
pub(super) fn view(
    table: &Table<Schedule>,
    (act, remove): (bool, bool),
    (router, locale): Viewer<'_>,
) -> TableView {
    let columns = [
        ("name", keys::WEB_SYSTEM_SCHEDULES_NAME),
        ("description", keys::WEB_SYSTEM_SCHEDULES_DESCRIPTION),
        ("state", keys::WEB_SYSTEM_SERVICES_STATE),
    ];
    let empty = keys::WEB_SYSTEM_SCHEDULES_EMPTY;
    let mut view = headed((table, empty), &columns, (false, locale))
        .head(Head::plain(said(locale, keys::WEB_SYSTEM_SCHEDULES_TIMES)));
    if act || remove {
        view = view.head(Head::hidden(said(locale, keys::WEB_SYSTEM_ACTIONS)));
    }
    for (index, row) in table.rows().iter().enumerate() {
        let id = format!("schedule-{}", index.saturating_add(1));
        let state = match row.active() {
            Some(true) => Cell::pill(locale, Pill::On, keys::WEB_SYSTEM_SCHEDULES_ACTIVE),
            Some(false) => Cell::pill(locale, Pill::Off, keys::WEB_SYSTEM_SCHEDULES_INACTIVE),
            None => Cell::missing(locale, keys::WEB_KIT_NOT_REPORTED),
        };
        let mut cells = vec![
            name_cell(row.name(), id.clone(), None),
            Cell::reported(locale, row.description().map(str::to_owned)),
            state,
            Cell::codes(
                locale,
                row.actions().iter().map(line).collect(),
                keys::WEB_SYSTEM_SCHEDULES_NO_TIMES,
            ),
        ];
        let acts = acts(row, (act, remove), (router, locale));
        if !acts.is_empty() {
            cells.push(Cell::acts(Layout::Wrapped("admin-actions"), acts, id));
        }
        view = view.row(cells);
    }
    view
}

/// The buttons of one schedule's row.
fn acts(row: &Schedule, (act, remove): (bool, bool), (router, locale): Viewer<'_>) -> Vec<Act> {
    let mut acts = Vec::new();
    if act {
        let href = with_query(
            &format!("/ui/r/{router}/system/schedules/action"),
            &[("name", row.name())],
        );
        acts.push(Act::open(
            locale,
            keys::WEB_SYSTEM_SCHEDULES_ADD_ACTION,
            href,
        ));
        acts.extend(
            row.actions()
                .iter()
                .filter(|item| item.time().is_some())
                .map(|item| action_removal(item, (router, locale))),
        );
    }
    if remove {
        let href = with_query(
            &format!("/ui/r/{router}/system/schedules/remove"),
            &[("name", row.name())],
        );
        acts.push(Act::opens(said(locale, keys::WEB_ROUTING_REMOVE), href).danger());
    }
    acts
}

/// The button removing one action of a schedule.
fn action_removal(row: &ActionRow, (router, locale): (&str, Locale)) -> Act {
    let href = with_query(
        &format!("/ui/r/{router}/system/schedules/action/remove"),
        &[
            ("name", row.schedule.as_str()),
            ("action", row.action.as_str()),
            ("minute", row.minute.as_str()),
            ("hour", row.hour.as_str()),
            ("days", row.days.as_str()),
        ],
    );
    let label = format!("{} {}", said(locale, keys::WEB_ROUTING_REMOVE), line(row));
    Act::opens(label, href).danger()
}
