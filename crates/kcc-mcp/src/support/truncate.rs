//! The per-call inputs of result shaping, field projection, and the byte-budget cut.

use serde_json::{Map, Value, json};

use crate::McpFailure;

/// Scalar members a cut result keeps: the failure code, the fail-safe message and field,
/// the outcome flags of a write, the handle and state of a job, the operation of a read,
/// and a list's own total.
const KEPT: [&str; 14] = [
    "error",
    "message",
    "field",
    "unsaved",
    "persists_immediately",
    "audit_pending",
    "request_id",
    "applied",
    "rebooting",
    "factory_reset",
    "job_id",
    "status",
    "op",
    "total",
];

/// The member of a read result that holds the answer.
const VALUE: &str = "value";

/// Reply member that reports router statuses; a projection never strips it.
const STATUSES: &str = "statuses";

/// What the parsed tool input contributes to shaping its result.
#[derive(Clone, Copy, Default)]
pub(crate) struct Shaping<'call> {
    /// Correlation id of the call.
    request_id: Option<&'call str>,
    /// Requested item members; empty keeps whole items.
    fields: &'call [String],
    /// Offset of the page the call asked for, for a tool with a `cursor` input.
    cursor: Option<usize>,
}

impl<'call> Shaping<'call> {
    /// Shaping for a call without projection or paging.
    pub(crate) const fn new(request_id: Option<&'call str>) -> Self {
        Self {
            request_id,
            fields: &[],
            cursor: None,
        }
    }

    /// The same call projecting its items to `fields` and paging from `cursor`.
    pub(crate) const fn with_input(self, fields: &'call [String], cursor: Option<usize>) -> Self {
        Self {
            request_id: self.request_id,
            fields,
            cursor,
        }
    }

    /// Keeps only the requested members of every object item of a top-level array, or of
    /// an array inside a `value` object.
    pub(super) fn project(&self, value: &mut Value) {
        if self.fields.is_empty() {
            return;
        }
        let Value::Object(object) = value else {
            return;
        };
        for (key, member) in object.iter_mut() {
            if key == STATUSES {
                continue;
            }
            if let Value::Array(items) = member {
                self.keep_fields(items);
                continue;
            }
            if let Value::Object(inner) = member
                && key == VALUE
            {
                inner
                    .values_mut()
                    .filter_map(Value::as_array_mut)
                    .for_each(|items| self.keep_fields(items));
            }
        }
    }

    /// Keeps only the requested members of every object in `items`.
    fn keep_fields(&self, items: &mut [Value]) {
        for item in items {
            if let Value::Object(members) = item {
                members.retain(|name, _nested| self.fields.contains(name));
            }
        }
    }

    /// The result cut to `cap` bytes: the kept scalar members, a `truncated` flag, the
    /// `bytes` of the whole result, and the longest prefix of the bulkiest array that fits,
    /// whether it sits at the top level or inside `value`. A cut array adds its `total`
    /// and the items `kept`, and `oversized_row` when not even its first item fits; it adds
    /// the next offset only where following it advances: an array inside `value` reports
    /// its own offset (a NAT sessions page), an array that is the whole `value`, or a
    /// top-level member, continues from the call's cursor. The object around an array
    /// inside `value` keeps its scalars, such as a page's offset. Refused when the kept
    /// scalars alone exceed `cap`.
    ///
    /// # Errors
    ///
    /// Returns an `McpFailure` naming the refusal or failure to report to the client.
    pub(super) fn cut(
        &self,
        value: &Value,
        bytes: usize,
        cap: usize,
    ) -> Result<String, McpFailure> {
        let object = value.as_object();
        let mut kept = Map::new();
        for key in KEPT {
            if let Some(scalar) = object
                .and_then(|members| members.get(key))
                .filter(|member| !member.is_array() && !member.is_object())
            {
                drop(kept.insert(key.to_owned(), scalar.clone()));
            }
        }
        drop(kept.insert("truncated".to_owned(), Value::Bool(true)));
        if !kept.contains_key("request_id") {
            drop(kept.insert("request_id".to_owned(), json!(self.request_id)));
        }
        drop(kept.insert("bytes".to_owned(), json!(bytes)));
        let Some(bulk) = object.and_then(Bulk::find) else {
            return encode(&Value::Object(kept), cap).ok_or(McpFailure::Internal);
        };
        if !kept.contains_key("total") {
            let total = bulk.reported("total").unwrap_or(bulk.items.len());
            drop(kept.insert("total".to_owned(), json!(total)));
        }
        let base = encode(&Value::Object(kept.clone()), cap).ok_or(McpFailure::Internal)?;
        let start = bulk.start(self.cursor);
        let page = |count: usize| {
            let mut cut = kept.clone();
            drop(cut.insert(bulk.member.to_owned(), bulk.with(count)));
            drop(cut.insert("kept".to_owned(), json!(count)));
            if count == 0 && !bulk.items.is_empty() {
                drop(cut.insert("oversized_row".to_owned(), Value::Bool(true)));
            }
            let following = match start {
                Some(offset) if count > 0 && count < bulk.items.len() => offset
                    .checked_add(count)
                    .map(|next| json!(next.to_string())),
                Some(_offset) if count == bulk.items.len() => object
                    .and_then(|members| members.get("next_cursor"))
                    .cloned(),
                Some(_) | None => None,
            };
            if let Some(next) = following {
                drop(cut.insert("next_cursor".to_owned(), next));
            }
            encode(&Value::Object(cut), cap)
        };
        let (mut low, mut high, mut best) = (0, bulk.items.len(), None);
        while low <= high {
            let middle = low.midpoint(high);
            if let Some(text) = page(middle) {
                best = Some(text);
                low = middle.saturating_add(1);
            } else if middle == 0 {
                break;
            } else {
                high = middle.saturating_sub(1);
            }
        }
        Ok(best.unwrap_or(base))
    }
}

/// The bulkiest array of a result and where it sits.
struct Bulk<'result> {
    /// The top-level member that holds the array, or the object around it.
    member: &'result str,
    /// The object around the array inside `member` and the array's key in it.
    within: Option<(&'result Map<String, Value>, &'result str)>,
    /// The array's items.
    items: &'result [Value],
}

impl<'result> Bulk<'result> {
    /// The bulkiest of the top-level arrays outside the kept members and the arrays of a
    /// `value` object.
    fn find(object: &'result Map<String, Value>) -> Option<Self> {
        let top = bulkiest_array(object).map(|(size, member, items)| {
            (
                size,
                Self {
                    member,
                    within: None,
                    items,
                },
            )
        });
        let inner = object
            .get(VALUE)
            .and_then(Value::as_object)
            .and_then(|inner| {
                bulkiest_array(inner).map(|(size, key, items)| {
                    (
                        size,
                        Self {
                            member: VALUE,
                            within: Some((inner, key)),
                            items,
                        },
                    )
                })
            });
        top.into_iter()
            .chain(inner)
            .max_by_key(|(size, _bulk)| *size)
            .map(|(_size, bulk)| bulk)
    }

    /// The member's value holding the first `count` items, inside the scalars of the object
    /// around them.
    fn with(&self, count: usize) -> Value {
        let prefix = Value::Array(self.items.iter().take(count).cloned().collect());
        let Some((inner, key)) = self.within else {
            return prefix;
        };
        let mut around = inner
            .iter()
            .filter(|(_name, member)| !member.is_array() && !member.is_object())
            .map(|(name, member)| (name.clone(), member.clone()))
            .collect::<Map<_, _>>();
        drop(around.insert(key.to_owned(), prefix));
        Value::Object(around)
    }

    /// The offset from which a client continues after the first `count` items: for an
    /// array inside `value`, the offset the answer itself reports, since only a read that
    /// pages reports one; otherwise the call's own `cursor`, which a tool with a `cursor`
    /// input applies to the array that is the whole `value` or a top-level member.
    fn start(&self, cursor: Option<usize>) -> Option<usize> {
        if self.within.is_some() {
            self.reported("offset")
        } else {
            cursor
        }
    }

    /// The count the object around the array reports as `name`, such as a page's
    /// `offset` or `total`.
    fn reported(&self, name: &str) -> Option<usize> {
        let (inner, _key) = self.within?;
        usize::try_from(inner.get(name)?.as_u64()?).ok()
    }
}

/// `value` encoded, when it fits `cap` bytes.
fn encode(value: &Value, cap: usize) -> Option<String> {
    serde_json::to_string(value)
        .ok()
        .filter(|text| text.len() <= cap)
}

/// The array member of `object` with the largest encoding, outside the kept members, with
/// that encoding's length.
fn bulkiest_array(object: &Map<String, Value>) -> Option<(usize, &str, &[Value])> {
    object
        .iter()
        .filter(|(key, _member)| !KEPT.contains(&key.as_str()))
        .filter_map(|(key, member)| {
            member.as_array().map(|items| {
                let size = serde_json::to_string(items).map_or(0, |text| text.len());
                (size, key.as_str(), items.as_slice())
            })
        })
        .max_by_key(|(size, _key, _items)| *size)
}
