//! What the DNS and VPN pages render: tables of cells with row actions, panels of
//! settings, and the region holding both, which a change sends again out of band.

use askama::Template;
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};

use crate::{
    page::{Localize as _, Shell},
    page_kit::{context::fragment_shell, read_failure::ReadProblem},
    table::{acts::Act, cells::Cell, view::TableView},
};

/// One panel: a title with an optional state, a note, settings, items and actions.
#[derive(Debug)]
pub(crate) struct Panel {
    /// Heading id.
    id: String,
    /// The localized title.
    title: String,
    /// The state pill: `data-status` and label.
    pill: Option<(String, String)>,
    /// A localized note under the title.
    note: String,
    /// Settings: id, label, value, Edit dialog.
    rows: Vec<(String, String, Option<String>, Option<String>)>,
    /// Identifiers listed under the settings, each with its action when it has one.
    items: Vec<(String, Option<Act>)>,
    /// The panel's actions.
    actions: Vec<Act>,
}

impl Panel {
    /// An empty panel `id` titled `title`.
    pub(crate) fn new(locale: Locale, id: &str, title: MessageKey) -> Self {
        Self {
            id: id.to_owned(),
            title: tr(locale, title, None),
            pill: None,
            note: String::new(),
            rows: Vec::new(),
            items: Vec::new(),
            actions: Vec::new(),
        }
    }

    /// Shows the state `cell` (a [`Cell::pill`]) beside the title.
    pub(crate) fn state(mut self, cell: &Cell) -> Self {
        self.pill = cell
            .status()
            .map(|status| (status.to_owned(), cell.shown_text()));
        self
    }

    /// Adds the note `text`.
    pub(crate) fn note(mut self, text: String) -> Self {
        self.note = text;
        self
    }

    /// Adds the setting `label` showing `value`, with Edit opening `edit` when given.
    pub(crate) fn row(
        self,
        (locale, label): (Locale, MessageKey),
        value: Option<String>,
        edit: Option<String>,
    ) -> Self {
        self.row_text(tr(locale, label, None), value, edit)
    }

    /// Adds the setting named by the text `label`, as [`Panel::row`] does.
    pub(crate) fn row_text(
        mut self,
        label: String,
        value: Option<String>,
        edit: Option<String>,
    ) -> Self {
        let id = format!("{}-{}", self.id, self.rows.len());
        self.rows.push((id, label, value, edit));
        self
    }

    /// Lists `items` under the settings.
    pub(crate) fn items(mut self, items: Vec<String>) -> Self {
        self.items = items.into_iter().map(|item| (item, None)).collect();
        self
    }

    /// Lists `items` under the settings, each with its own action.
    pub(crate) fn acted_items(mut self, items: Vec<(String, Option<Act>)>) -> Self {
        self.items = items;
        self
    }

    /// Adds the action `act`.
    pub(crate) fn act(mut self, act: Act) -> Self {
        self.actions.push(act);
        self
    }
}

/// The region of a tab: a read problem, panels and a table.
#[derive(Template)]
#[template(path = "partials/dns_vpn_region.html")]
pub(crate) struct Region {
    /// Locale carrier.
    shell: Shell,
    /// Why the router could not be read; empty when it was.
    problem: String,
    /// kcc's technical detail of a failed read.
    detail: Option<String>,
    /// Panels above the table.
    panels: Vec<Panel>,
    /// The table.
    table: Option<TableView>,
    /// Whether the region replaces the page's out of band.
    oob: bool,
}

localized!(Region);
fragment!(Region);

impl Region {
    /// An empty region in `locale`.
    pub(crate) const fn new(locale: Locale) -> Self {
        Self {
            shell: fragment_shell(locale),
            problem: String::new(),
            detail: None,
            panels: Vec::new(),
            table: None,
            oob: false,
        }
    }

    /// A region saying why the router could not be read: the localized `reason`.
    pub(crate) fn failed(locale: Locale, reason: String) -> Self {
        Self {
            problem: reason,
            ..Self::new(locale)
        }
    }

    /// A region saying why a router read failed: `problem` and its detail.
    pub(crate) fn unread(locale: Locale, problem: &ReadProblem) -> Self {
        Self {
            problem: problem.text(locale),
            detail: problem.detail().map(str::to_owned),
            ..Self::new(locale)
        }
    }

    /// Adds `panel`.
    pub(crate) fn panel(mut self, panel: Panel) -> Self {
        self.panels.push(panel);
        self
    }

    /// Shows `table`.
    pub(crate) fn table(mut self, table: TableView) -> Self {
        self.table = Some(table);
        self
    }

    /// The region as an out-of-band replacement of the page's.
    pub(crate) const fn out_of_band(mut self) -> Self {
        self.oob = true;
        self
    }
}
