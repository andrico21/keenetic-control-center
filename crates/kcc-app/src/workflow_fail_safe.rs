//! The router's fail-safe timer as `show last-change` reports it.
//!
//! A 5.1.10 router's `fail-safe` object has `action`, `unsaved`, `time-left`, `rollback` and
//! `blocked`, and no `active` member: `action` names what the armed timer does (`reboot`)
//! and is empty while the timer is off. Right after an arm `time-left` may still be `0`, so
//! only `action` tells an armed timer from one that is off. The manuals of 4.3 and 5.0 name
//! a boolean `active` instead, which no router seen so far sends: it is read only from an
//! object without an `action`, so that a line nobody has tested keeps working.

use serde_json::Value;

/// The JSON pointer, in a `show last-change` answer, of the `fail-safe` object.
pub const POINTER: &str = "/fail-safe";

/// Whether the `fail-safe` object of `show last-change` reports an armed timer: `Some` only
/// when the object says so.
///
/// `action` decides whenever the router sends it: a text that is not empty is an armed
/// timer, an empty one a timer that is off, and any other kind of value says nothing. Only
/// an object without `action` is read by its boolean `active`. Anything else is `None`,
/// which no caller may take for armed or for off.
#[inline]
#[must_use]
pub fn armed(fail_safe: &Value) -> Option<bool> {
    fail_safe.get("action").map_or_else(
        || fail_safe.get("active").and_then(Value::as_bool),
        |action| action.as_str().map(action_armed),
    )
}

/// Whether the fail-safe timer's `action` text names an armed timer.
#[inline]
#[must_use]
pub const fn action_armed(action: &str) -> bool {
    !action.is_empty()
}

#[cfg(test)]
#[expect(
    clippy::missing_panics_doc,
    reason = "test assertions are not rendered API documentation"
)]
mod tests {
    use serde_json::json;

    use super::armed;

    /// Todo 32: the real shape's `action` decides, a boolean `active` decides only without
    /// one, and anything else is unknown.
    #[test]
    fn the_action_text_tells_an_armed_timer() {
        for (fail_safe, expected) in [
            (json!({"action": "reboot", "time-left": 0_i32}), Some(true)),
            (json!({"action": "", "time-left": 0_i32}), Some(false)),
            (json!({"action": "reboot", "active": false}), Some(true)),
            (json!({"action": "", "active": true}), Some(false)),
            (json!({"action": null, "active": true}), None),
            (json!({"active": true}), Some(true)),
            (json!({"active": false}), Some(false)),
            (json!({"active": "true"}), None),
            (json!({"active": 1_i32}), None),
            (json!({"active": null}), None),
            (json!({}), None),
        ] {
            assert_eq!(armed(&fail_safe), expected, "{fail_safe}");
        }
    }
}
