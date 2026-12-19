//! The Storage card: the volumes of `show media`, at most [`MAX_VOLUMES`] of them, each
//! with its used space, free space and size.

use fluent_bundle::FluentArgs;
use kcc_domain::storage::MediaVolume;
use kcc_i18n::{
    bundle::{MessageKey, tr},
    format, keys,
    locale::Locale,
};
use serde_json::Value;

use crate::table::{cells::Cell, head::Head, view::TableView};

/// The most volumes the card lists; the Storage page lists every one.
const MAX_VOLUMES: usize = 6;

/// The Storage card: its table (or the note in its place) and, when volumes are left out,
/// how many it shows.
#[derive(Debug, Clone)]
pub(crate) struct StorageCard {
    /// The volume table, or the "not available" or "no storage" note.
    table: TableView,
    /// "Shown: N of M", when the router has more volumes than the card lists.
    more: Option<String>,
}

impl StorageCard {
    /// The card of the `show media` answer `media` of the router `router`, in `locale`:
    /// `Null` (the read failed) or an answer that does not decode is "not available", no
    /// volume is "no storage".
    pub(crate) fn new(router: &str, media: &Value, locale: Locale) -> Self {
        if media.is_null() {
            return Self::noted(keys::WEB_DASHBOARD_STORAGE_UNAVAILABLE, locale);
        }
        let Ok(volumes) = MediaVolume::from_media_answer(router, media) else {
            return Self::noted(keys::WEB_DASHBOARD_STORAGE_UNAVAILABLE, locale);
        };
        if volumes.is_empty() {
            return Self::noted(keys::WEB_SYSTEM_STORAGE_NO_MEDIA, locale);
        }
        let headed = [
            keys::WEB_DASHBOARD_STORAGE_VOLUME,
            keys::WEB_DASHBOARD_STORAGE_USED,
            keys::WEB_SYSTEM_STORAGE_FREE,
            keys::WEB_SYSTEM_STORAGE_SIZE,
        ]
        .into_iter()
        .fold(TableView::new("table").compact().nested(), |view, key| {
            view.head(Head::plain(tr(locale, key, None)))
        });
        let table = volumes
            .iter()
            .take(MAX_VOLUMES)
            .fold(headed, |view, volume| view.row(row(volume, locale)));
        let more = (volumes.len() > MAX_VOLUMES).then(|| {
            let mut args = FluentArgs::new();
            let count =
                |rows: usize| format::integer(locale, u64::try_from(rows).unwrap_or(u64::MAX));
            args.set("shown", count(MAX_VOLUMES));
            args.set("total", count(volumes.len()));
            tr(locale, keys::WEB_DASHBOARD_STORAGE_MORE, Some(&args))
        });
        Self { table, more }
    }

    /// The card with only the note `key` in `locale`.
    fn noted(key: MessageKey, locale: Locale) -> Self {
        Self {
            table: TableView::new("table").blank("panel__note", tr(locale, key, None)),
            more: None,
        }
    }

    /// The volume table (or the note in its place) and "Shown: N of M", when volumes are
    /// left out.
    pub(crate) fn into_parts(self) -> (TableView, Option<String>) {
        (self.table, self.more)
    }
}

/// The cells of `volume`: its name, used space with its share, free space and size.
fn row(volume: &MediaVolume, locale: Locale) -> Vec<Cell> {
    let bytes = |value: Option<u64>| value.map(|count| format::bytes(locale, count));
    let used = volume
        .size
        .zip(volume.free)
        .and_then(|(size, free)| Some((size.checked_sub(free)?, size)))
        .map(|(used, size)| {
            let share = used.saturating_mul(100).checked_div(size).unwrap_or(0);
            let mut args = FluentArgs::new();
            args.set("used", format::bytes(locale, used));
            args.set("percent", format::percent(locale, share));
            tr(locale, keys::WEB_DASHBOARD_STORAGE_USAGE, Some(&args))
        });
    vec![
        Cell::reported(locale, name(volume).map(super::bounded)),
        Cell::reported(locale, used).class("numeric"),
        Cell::reported(locale, bytes(volume.free)).class("numeric"),
        Cell::reported(locale, bytes(volume.size)).class("numeric"),
    ]
}

/// What people read for `volume`: its label, else its medium and partition, else its
/// medium.
fn name(volume: &MediaVolume) -> Option<String> {
    let medium = volume.id.as_deref().filter(|id| !id.is_empty());
    volume
        .label
        .clone()
        .filter(|label| !label.is_empty())
        .or_else(|| {
            medium
                .zip(volume.partition.as_deref())
                .map(|(id, part)| format!("{id} {part}"))
        })
        .or_else(|| medium.map(str::to_owned))
}
