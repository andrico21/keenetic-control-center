//! The media rows of the storage page: one per medium, listing each of its partitions.

use kcc_domain::storage::MediaVolume;
use kcc_i18n::{format, locale::Locale};
use serde_json::Value;

use crate::table::{
    Direction, Sort,
    rows::{Row, SortKey},
};

/// One partition of a medium, or the medium itself when it has none.
#[derive(Debug, Clone)]
pub(super) struct Part {
    /// Volume label.
    label: Option<String>,
    /// Filesystem.
    filesystem: Option<String>,
    /// Size in bytes.
    size: Option<u64>,
    /// Free bytes.
    free: Option<u64>,
    /// Size, as people read it.
    size_text: Option<String>,
    /// Free space, as people read it.
    free_text: Option<String>,
}

impl Part {
    /// Volume label.
    pub(super) fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// Filesystem.
    pub(super) fn filesystem(&self) -> Option<&str> {
        self.filesystem.as_deref()
    }

    /// Size, as people read it.
    pub(super) fn size_text(&self) -> Option<&str> {
        self.size_text.as_deref()
    }

    /// Free space, as people read it.
    pub(super) fn free_text(&self) -> Option<&str> {
        self.free_text.as_deref()
    }
}

/// One mounted medium.
#[derive(Debug, Clone)]
pub(super) struct Medium {
    /// Router media id, such as `Media0`.
    id: String,
    /// Its partitions, in the order the router lists them; at least one.
    parts: Vec<Part>,
    /// Whether the router can initialize it with ext4.
    initializable: bool,
}

impl Row for Medium {
    const COLUMNS: &'static [&'static str] = &["id", "label", "filesystem", "size", "free"];
    const DEFAULT: Sort = Sort::new("id", Direction::Ascending);

    fn key(&self, column: &str) -> SortKey {
        let first = self.parts.first();
        let number = |value: Option<u64>| {
            value.map_or(SortKey::Missing, |bytes| SortKey::Number(bytes.into()))
        };
        let text =
            |value: Option<&String>| value.map_or(SortKey::Missing, |found| SortKey::text(found));
        match column {
            "label" => text(first.and_then(|part| part.label.as_ref())),
            "filesystem" => text(first.and_then(|part| part.filesystem.as_ref())),
            "size" => number(first.and_then(|part| part.size)),
            "free" => number(first.and_then(|part| part.free)),
            _ => SortKey::text(&self.id),
        }
    }

    fn matches(&self, needle: &str) -> bool {
        self.parts
            .iter()
            .flat_map(|part| [part.label.as_ref(), part.filesystem.as_ref()])
            .chain([Some(&self.id)])
            .flatten()
            .any(|field| field.to_lowercase().contains(needle))
    }
}

impl Medium {
    /// Router media id.
    pub(super) fn id(&self) -> &str {
        &self.id
    }

    /// Its partitions, in the order the router lists them.
    pub(super) fn parts(&self) -> &[Part] {
        &self.parts
    }

    /// Whether the router can initialize it with ext4.
    pub(super) const fn initializable(&self) -> bool {
        self.initializable
    }
}

/// The media of `volumes`, one per id in the order of their first volume; a volume
/// without an id is not shown.
pub(super) fn media(volumes: Vec<MediaVolume>, locale: Locale) -> Vec<Medium> {
    let mut media = Vec::<Medium>::new();
    for volume in volumes {
        let Some(id) = volume.id else {
            continue;
        };
        let initializable = volume
            .extra
            .get("initialize-supported")
            .and_then(Value::as_array)
            .is_some_and(|kinds| kinds.iter().any(|kind| kind.as_str() == Some("ext4")));
        let part = Part {
            size_text: volume.size.map(|bytes| format::bytes(locale, bytes)),
            free_text: volume.free.map(|bytes| format::bytes(locale, bytes)),
            label: volume.label,
            filesystem: volume.filesystem,
            size: volume.size,
            free: volume.free,
        };
        if let Some(medium) = media.iter_mut().find(|medium| medium.id == id) {
            medium.parts.push(part);
            medium.initializable |= initializable;
        } else {
            media.push(Medium {
                id,
                parts: vec![part],
                initializable,
            });
        }
    }
    media
}
