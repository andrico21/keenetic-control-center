//! `show rc` requests for top-level nodes the running configuration lacks.
//!
//! KN-1811 5.1.10 fails the whole request when it asks two or more sub-keys under such a
//! node (HTTP 500 with an empty body), and answers the whole node, or one path below it,
//! with the router's "not found" status.

use serde_json::{Value, json};

/// The status KN-1811 5.1.10 answers for `node` when the running configuration lacks it.
pub(super) fn not_found(node: &str) -> Value {
    json!({"status": [{
        "status": "error",
        "code": "1179781",
        "ident": "Core::Configurator",
        "message": format!("not found: {node}"),
    }]})
}

/// Whether `node` is a refusal: an object whose only member is a `status` list with an
/// error in it (a captured "not found", or a [`not_found`] answer).
pub(super) fn is_refusal(node: &Value) -> bool {
    node.as_object().is_some_and(|members| {
        members.len() == 1
            && members
                .get("status")
                .and_then(Value::as_array)
                .is_some_and(|items| {
                    items
                        .iter()
                        .any(|item| item.get("status").and_then(Value::as_str) == Some("error"))
                })
    })
}

/// The answer to the `show rc` request `request`, given `found`, the configuration read
/// through it; `None` when the router fails the request with HTTP 500.
///
/// A requested top-level node that `found` answers with a refusal is refused; with
/// `absent_refused`, so is one `found` lacks (the simulator; a replay leaves a root it has
/// no answer for absent). A refused node asked with two or more sub-keys fails the request;
/// otherwise its answer is the refusal.
pub(super) fn answer(request: &Value, mut found: Value, absent_refused: bool) -> Option<Value> {
    let Some(members) = found.as_object_mut() else {
        return Some(found);
    };
    for (node, below) in request.as_object().into_iter().flatten() {
        let refusal = match members.get(node) {
            Some(answered) if is_refusal(answered) => answered.clone(),
            None if absent_refused => not_found(node),
            Some(_) | None => continue,
        };
        if below.as_object().is_some_and(|keys| keys.len() >= 2) {
            return None;
        }
        drop(members.insert(node.clone(), refusal));
    }
    Some(found)
}
