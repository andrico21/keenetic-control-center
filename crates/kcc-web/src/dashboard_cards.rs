//! The dashboard cards beside the router's own facts.
//!
//! Clients per segment, storage and the KeenDNS domain name, each built from an item the
//! poller already keeps on its default cadence. A card whose item could not be read says
//! so itself; it never hides the others.

mod domain;
mod storage;

use kcc_app::poller::Snapshot;
use kcc_i18n::{bundle::tr, keys, locale::Locale};

use self::{domain::DomainCard, storage::StorageCard};
use crate::{
    segment_clients::{segments, table as segments_table},
    table::view::TableView,
};

/// A card holding one table: rendered by one loop, so the dashboard's render method
/// inlines the table markup once however many such cards it shows.
#[derive(Debug, Clone)]
pub(crate) struct TableCard {
    /// The heading's element id.
    id: &'static str,
    /// The localized heading.
    title: String,
    /// The table, or the note in its place.
    table: TableView,
    /// The note under the table.
    note: Option<String>,
}

impl TableCard {
    /// The heading's element id.
    pub(crate) const fn id(&self) -> &'static str {
        self.id
    }

    /// The localized heading.
    pub(crate) fn title(&self) -> &str {
        &self.title
    }

    /// The table, or the note in its place.
    pub(crate) const fn table(&self) -> &TableView {
        &self.table
    }

    /// The note under the table.
    pub(crate) fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }
}

/// The cards of one router's dashboard.
#[derive(Debug, Clone, Default)]
pub(crate) struct Cards {
    /// Clients per segment (when any client has a segment), then storage.
    tables: Vec<TableCard>,
    /// The KeenDNS domain name.
    domain: DomainCard,
}

impl Cards {
    /// The cards of `snapshot`, polled from the router `router` (its profile id, which the
    /// value-free decode warnings name), in `locale`.
    pub(crate) fn new(router: &str, snapshot: &Snapshot, locale: Locale) -> Self {
        let rows = segments(&snapshot.hotspot);
        let segment_card = (!rows.is_empty()).then(|| TableCard {
            id: "segments-title",
            title: tr(locale, keys::WEB_DASHBOARD_SEGMENTS_TITLE, None),
            table: segments_table(&rows, locale),
            note: Some(tr(locale, keys::WEB_DASHBOARD_SEGMENTS_NOTE, None)),
        });
        let (table, note) = StorageCard::new(router, &snapshot.media, locale).into_parts();
        let storage_card = TableCard {
            id: "storage-title",
            title: tr(locale, keys::WEB_SYSTEM_STORAGE_TITLE, None),
            table,
            note,
        };
        Self {
            tables: segment_card.into_iter().chain([storage_card]).collect(),
            domain: DomainCard::new(router, &snapshot.ndns),
        }
    }

    /// The cards holding a table, in page order.
    pub(crate) fn tables(&self) -> &[TableCard] {
        &self.tables
    }

    /// The Domain name card.
    pub(crate) const fn domain(&self) -> &DomainCard {
        &self.domain
    }
}
