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

/// The most characters a card shows of a name the router reports: the longest a DNS name
/// can be, so a real KeenDNS name or volume label is never cut.
const MAX_NAME_CHARS: usize = 253;

/// `name`, cut to [`MAX_NAME_CHARS`] characters with an ellipsis when it is longer.
fn bounded(name: String) -> String {
    match name.char_indices().nth(MAX_NAME_CHARS) {
        Some((end, _)) => format!("{}\u{2026}", name.get(..end).unwrap_or_default()),
        None => name,
    }
}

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

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
mod tests {
    use super::{MAX_NAME_CHARS, bounded};

    /// A name of the longest DNS length stays whole; one character more is cut there, by
    /// characters rather than bytes (a two-byte Cyrillic letter), and ends in an ellipsis.
    #[test]
    fn a_name_is_cut_after_the_longest_dns_length() {
        let longest = "\u{44f}".repeat(MAX_NAME_CHARS);
        assert_eq!(bounded(longest.clone()), longest);
        let longer = format!("{longest}z");
        assert_eq!(bounded(longer), format!("{longest}\u{2026}"));
        assert_eq!(MAX_NAME_CHARS, 253);
    }
}
