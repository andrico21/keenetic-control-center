//! The size a request body may have before it is walked.

use serde_json::Value;

use crate::ValidationIssue;

/// Most nested objects in a request body: the catalog's deepest path has six words.
pub(crate) const MAX_DEPTH: usize = 16;

/// Most members, at every depth together, in a request body: a body naming every
/// configuration path of the catalog once holds well under half of this.
pub(crate) const MAX_NODES: usize = 4_096;

/// Whether `value` nests at most [`MAX_DEPTH`] objects and holds at most [`MAX_NODES`]
/// members. The count never recurses and stops at the first excess, so a hostile body costs
/// no more than the bound.
fn within(value: &Value) -> bool {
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

/// Walks the request body `value` with `walk` when it is within the bounds. A body over them
/// is refused whole, as one invalid value at `field`, and none of it is walked.
pub(crate) fn walk_within(
    value: &Value,
    field: &str,
    issues: &mut Vec<ValidationIssue>,
    walk: impl FnOnce(&mut Vec<ValidationIssue>),
) {
    if within(value) {
        walk(issues);
    } else {
        issues.push(ValidationIssue::InvalidValue {
            field: field.to_owned(),
        });
    }
}
