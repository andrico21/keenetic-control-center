//! Simulated `media <name> initialize <preset>`: the medium shows no filesystem while the
//! router prepares it and its new filesystem from the third following `show media` read.
//!
//! The answer is the router's object keyed by medium name, whose partitions are emptied
//! while the medium is prepared and then show the new `fstype`; a list fixture (the
//! previous shape) gets its `filesystem` field removed and then set instead.

use alloc::collections::BTreeMap;

use serde_json::{Map, Value};

/// The `show media` read, counted from the `initialize` line, that shows the new filesystem.
const DONE_AT_READ: u8 = 3;

/// The media an `initialize` line named.
#[derive(Debug, Default)]
pub(super) struct MediaInit {
    /// Per medium id: the filesystem it gets and the reads left until it shows (0: shown).
    media: BTreeMap<String, (String, u8)>,
}

impl MediaInit {
    /// Starts initializing `name` with `preset` (`ntfs`, or ext4 for `ext4` and `default`).
    pub(super) fn start(&mut self, name: &str, preset: &str) {
        let filesystem = if preset == "ntfs" { "ntfs" } else { "ext4" };
        drop(
            self.media
                .insert(name.to_owned(), (filesystem.to_owned(), DONE_AT_READ)),
        );
    }

    /// Counts one `show media` read and shows each initialized medium's state in `answer`.
    pub(super) fn read(&mut self, answer: &mut Value) {
        for (name, (filesystem, left)) in &mut self.media {
            *left = left.saturating_sub(1);
            let shown = (*left == 0).then_some(filesystem.as_str());
            match answer {
                Value::Object(media) => {
                    if let Some(medium) = media.get_mut(name).and_then(Value::as_object_mut) {
                        partitions(medium, shown);
                    }
                }
                Value::Array(volumes) => {
                    for fields in volumes
                        .iter_mut()
                        .filter(|volume| volume.get("id").and_then(Value::as_str) == Some(name))
                        .filter_map(Value::as_object_mut)
                    {
                        set(fields, "filesystem", shown);
                    }
                }
                Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            }
        }
    }
}

/// Whether `answer` (an object keyed by medium name, or a list of volumes with an `id`)
/// lists the medium `name`.
pub(super) fn listed(answer: &Value, name: &str) -> bool {
    match answer {
        Value::Object(media) => media.contains_key(name),
        Value::Array(volumes) => volumes
            .iter()
            .any(|volume| volume.get("id").and_then(Value::as_str) == Some(name)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

/// Empties the partitions of `medium` while it is prepared (`shown` is none), else gives
/// each partition the filesystem `shown` (a medium left without one gets `Partition1`).
fn partitions(medium: &mut Map<String, Value>, shown: Option<&str>) {
    let Some(filesystem) = shown else {
        drop(medium.insert("partition".to_owned(), Value::Object(Map::new())));
        return;
    };
    let listed = medium
        .entry("partition")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(parts) = listed.as_object_mut() {
        if parts.is_empty() {
            let created = serde_json::json!({"id": "Partition1", "state": "MOUNTED"});
            drop(parts.insert("Partition1".to_owned(), created));
        }
        for fields in parts.values_mut().filter_map(Value::as_object_mut) {
            set(fields, "fstype", Some(filesystem));
        }
    }
}

/// Sets `field` of `fields` to `value`, or removes it for none.
fn set(fields: &mut Map<String, Value>, field: &str, value: Option<&str>) {
    match value {
        Some(text) => drop(fields.insert(field.to_owned(), Value::String(text.to_owned()))),
        None => drop(fields.remove(field)),
    }
}
