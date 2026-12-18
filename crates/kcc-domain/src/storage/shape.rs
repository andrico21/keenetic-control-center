//! The `show media` and `show usb` answers of a real router as rows of the typed models.
//!
//! The router keys media by name, each medium's partitions by partition id, and USB
//! devices by id under `device`. The rows carry no router key in a path the decoder could
//! report: a row's position names it.

use serde_json::{Map, Value};

use super::MediaVolume;
use crate::{Result, decode, lenient};

/// The medium fields each of its volumes carries; a partition field of the same name wins.
const LENT: [&str; 5] = [
    "initialize-supported",
    "bus",
    "removable",
    "ejectable",
    "state",
];

/// The partition fields the typed volume fields carry, each with the field it fills.
const TYPED: [(&str, &str); 4] = [
    ("label", "label"),
    ("fstype", "filesystem"),
    ("total", "size"),
    ("free", "free"),
];

/// Partition fields never copied as they are: the typed fields carry them, or their name is
/// a typed volume field's, which a row must hold once.
const KEPT_OUT: [&str; 8] = [
    "id",
    "label",
    "fstype",
    "total",
    "free",
    "filesystem",
    "size",
    "partition",
];

/// The volume rows of a `show media` answer: one per partition, or one for a medium
/// without partitions, whose `size` is the medium's.
///
/// Every row's `id` is the medium's key and `partition` the partition's id (its key when
/// it has none). A list (the previous shape) and an object with a member that is not an
/// object are returned unchanged for the decoder to judge.
pub(super) fn volumes(answer: &Value) -> Value {
    let Value::Object(media) = answer else {
        return answer.clone();
    };
    if !media.values().all(Value::is_object) {
        return answer.clone();
    }
    media
        .iter()
        .flat_map(|(key, medium)| medium_rows(key, medium))
        .collect()
}

impl MediaVolume {
    /// The volumes of a `show media` `answer` already read from the router logged as
    /// `router`, such as the poller's: one per partition of each medium, each with the
    /// medium's name as `id`, and one for a medium without partitions.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DomainError::UnreadableAnswer`] naming the first value that does not
    /// fit a volume.
    #[inline]
    pub fn from_media_answer(router: &str, answer: &Value) -> Result<Vec<Self>> {
        decode::value(router, "show media", &volumes(answer))
    }
}

/// The rows of the medium `key`.
fn medium_rows(key: &str, medium: &Value) -> Vec<Value> {
    let lent: Map<String, Value> = LENT
        .iter()
        .filter_map(|name| Some(((*name).to_owned(), medium.get(*name)?.clone())))
        .collect();
    let listed = medium
        .get("partition")
        .and_then(Value::as_object)
        .filter(|partitions| !partitions.is_empty());
    let Some(partitions) = listed else {
        let mut row = lent;
        if let Some(size) = medium.get("size") {
            drop(row.insert("size".to_owned(), size.clone()));
        }
        drop(row.insert("id".to_owned(), Value::String(key.to_owned())));
        return vec![Value::Object(row)];
    };
    partitions
        .iter()
        .map(|(name, partition)| volume(key, name, partition, &lent))
        .collect()
}

/// The row of the partition `name` of the medium `key`; a partition that is not an object
/// stays as it is for the decoder to refuse.
fn volume(key: &str, name: &str, partition: &Value, lent: &Map<String, Value>) -> Value {
    let Value::Object(fields) = partition else {
        return partition.clone();
    };
    let mut row = lent.clone();
    for (field, value) in fields {
        if !KEPT_OUT.contains(&field.as_str()) {
            drop(row.insert(field.clone(), value.clone()));
        }
    }
    for (from, to) in TYPED {
        if let Some(value) = fields.get(from) {
            drop(row.insert(to.to_owned(), value.clone()));
        }
    }
    let id = fields
        .get("id")
        .cloned()
        .unwrap_or_else(|| Value::String(name.to_owned()));
    drop(row.insert("partition".to_owned(), id));
    drop(row.insert("id".to_owned(), Value::String(key.to_owned())));
    Value::Object(row)
}

/// The device rows of a `show usb` answer: one connected device per key under `device`
/// (an `id` member of the device wins over its key). A list (the previous shape) is
/// returned unchanged and `{}` is no device.
pub(super) fn devices(answer: &Value) -> Value {
    let inner = lenient::unwrap_envelope(answer, "device");
    if !inner.is_object() {
        return inner;
    }
    let mut rows = lenient::keyed_rows(&inner, "id");
    if let Value::Array(items) = &mut rows {
        for fields in items.iter_mut().filter_map(Value::as_object_mut) {
            _ = fields.entry("connected").or_insert(Value::Bool(true));
        }
    }
    rows
}
