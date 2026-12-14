//! The tables of the IPv6 pages: rows of text with an optional removal, in one region.

use askama::Template;
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use crate::{
    page::{Localize as _, Shell},
    page_kit::context::fragment_shell,
    table::{
        Direction, Sort,
        acts::Act,
        cells::{Cell, Layout},
        head::Head,
        rows::{Row, SortKey, Table, TableQuery},
        view::TableView,
    },
};

/// The most columns of a grid.
const COLUMNS: usize = 6;

/// One row of a grid: its text, and where its removal asks first, when it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GridRow {
    /// The cells' text, in column order.
    fields: Vec<String>,
    /// The address of the removal's confirmation.
    remove: Option<String>,
}

impl GridRow {
    /// A row of `fields` with the removal at `remove`.
    pub(crate) const fn new(fields: Vec<String>, remove: Option<String>) -> Self {
        Self { fields, remove }
    }

    /// The text of column `index`.
    fn field(&self, index: usize) -> &str {
        self.fields.get(index).map_or("", String::as_str)
    }
}

impl Row for GridRow {
    const COLUMNS: &'static [&'static str] = &["c0", "c1", "c2", "c3", "c4", "c5"];

    const DEFAULT: Sort = Sort::new("c0", Direction::Ascending);

    fn key(&self, column: &str) -> SortKey {
        let index = column
            .strip_prefix('c')
            .and_then(|digits| digits.parse::<usize>().ok())
            .unwrap_or_default();
        SortKey::text(self.field(index))
    }

    fn matches(&self, needle: &str) -> bool {
        self.fields
            .iter()
            .any(|field| field.to_lowercase().contains(needle))
    }
}

/// A grid in its region (`partials/firewall_ipv6_region.html`).
#[derive(Template)]
#[template(path = "partials/firewall_ipv6_region.html")]
pub(crate) struct Region {
    /// Locale carrier.
    shell: Shell,
    /// Whether the region replaces the page's region out of band.
    oob: bool,
    /// What the page says above the table.
    note: Option<String>,
    /// The shown page of rows.
    table: TableView,
}

localized!(Region);

impl Region {
    /// The region for an out-of-band swap.
    pub(crate) const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }
}

/// The note that stands in place of a table the firmware has no commands for.
#[derive(Template)]
#[template(path = "partials/firewall_ipv6_note.html")]
pub(crate) struct NoteRegion {
    /// Locale carrier.
    shell: Shell,
    /// Whether the region replaces the page's region out of band.
    oob: bool,
    /// The note.
    note: String,
}

localized!(NoteRegion);

impl NoteRegion {
    /// The note `note` in `locale`.
    pub(crate) const fn new(locale: Locale, note: String) -> Self {
        Self {
            shell: fragment_shell(locale),
            oob: false,
            note,
        }
    }
}

/// What a grid shows: its columns' headings, the text shown when it is empty, the address its
/// sorting and paging stay at, and the removal's label when rows have one.
pub(crate) struct GridLayout<'grid> {
    /// The headings, one per column (at most six).
    heads: &'grid [MessageKey],
    /// The text shown when the table is empty.
    empty: MessageKey,
    /// The address of the page.
    base: String,
    /// The text above the table.
    note: Option<String>,
}

impl<'grid> GridLayout<'grid> {
    /// A layout with the column `heads`, the `empty` text and the address `base` of the page.
    pub(crate) const fn new(heads: &'grid [MessageKey], empty: MessageKey, base: String) -> Self {
        Self {
            heads,
            empty,
            base,
            note: None,
        }
    }

    /// The layout with `note` above the table.
    pub(crate) fn with_note(mut self, note: String) -> Self {
        self.note = Some(note);
        self
    }
}

/// The region of `rows` in `locale`, with a Remove action on the rows that have one when
/// `removable`.
pub(crate) fn region(
    (rows, query): (Vec<GridRow>, &TableQuery),
    layout: GridLayout<'_>,
    (removable, locale): (bool, Locale),
) -> Region {
    let table = Table::new(rows, query, layout.base);
    let mut view = TableView::filtered("table routing-table", &table, (locale, layout.empty));
    for (index, key) in layout.heads.iter().take(COLUMNS).enumerate() {
        if let Some(column) = GridRow::COLUMNS.get(index) {
            view = view.head(Head::sorted(tr(locale, *key, None), table.header(column)));
        }
    }
    if removable {
        view = view.head(Head::hidden(tr(locale, keys::WEB_CLIENTS_ACTIONS, None)));
    }
    for (position, row) in table.rows().iter().enumerate() {
        let id = format!("ipv6-row-{}", position.saturating_add(1));
        let mut cells: Vec<Cell> = row
            .fields
            .iter()
            .enumerate()
            .map(|(index, text)| {
                let cell = Cell::code(text.clone());
                if index == 0 {
                    cell.attr("id", id.clone()).head()
                } else {
                    cell
                }
            })
            .collect();
        if removable {
            let act = row.remove.as_ref().map_or_else(
                || Act::note(tr(locale, keys::WEB_NAT_EXPLORER_ONLY, None)),
                |href| {
                    Act::opens(tr(locale, keys::WEB_ROUTING_REMOVE, None), href.clone()).danger()
                },
            );
            cells.push(Cell::acts(Layout::Inline, vec![act], id).class("lan-actions"));
        }
        view = view.row(cells);
    }
    Region {
        shell: fragment_shell(locale),
        oob: false,
        note: layout.note,
        table: view,
    }
}
