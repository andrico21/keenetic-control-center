//! The size a read body may have before it is walked.

use serde_json::Value;

/// Most nested objects in a read body: the catalog's deepest path has six words.
pub(crate) const MAX_DEPTH: usize = 16;

/// Most members, at every depth together, in a read body: a body naming every
/// configuration path of the catalog once holds well under half of this.
pub(crate) const MAX_NODES: usize = 4_096;

/// Whether `value` nests at most [`MAX_DEPTH`] objects and holds at most [`MAX_NODES`]
/// members. The count never recurses and stops at the first excess, so a hostile body costs
/// no more than the bound.
pub(super) fn within(value: &Value) -> bool {
    let mut pending = vec![(value, 1_usize)];
    let mut members = 0_usize;
    while let Some((node, depth)) = pending.pop() {
        let Value::Object(object) = node else {
            continue;
        };
        members = members.saturating_add(object.len());
        if depth > MAX_DEPTH || members > MAX_NODES {
            return false;
        }
        pending.extend(
            object
                .values()
                .map(|child| (child, depth.saturating_add(1))),
        );
    }
    true
}
