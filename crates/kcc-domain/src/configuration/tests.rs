//! The recovery mode table and the typed reading of the fail-safe timer.
#![expect(
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]

use serde_json::json;

use super::*;

fn baseline(fail_safe: Value) -> LastChange {
    LastChange::new(
        String::new(),
        String::new(),
        String::new(),
        false,
        fail_safe,
    )
}

#[test]
fn decide_follows_the_recovery_table() {
    let timer = baseline(json!({"action": "", "time-left": 0_i32}));
    let none = baseline(json!({}));
    let other = SystemMode::Other("bridge".to_owned());
    let rows = [
        (Some(SystemMode::Router), &none, Ok(SafetyMode::Router)),
        (
            Some(SystemMode::Extender),
            &timer,
            Ok(SafetyMode::ScheduledReboot),
        ),
        (
            Some(SystemMode::Ap),
            &timer,
            Ok(SafetyMode::ScheduledReboot),
        ),
        (
            Some(SystemMode::Repeater),
            &none,
            Ok(SafetyMode::ScheduledReboot),
        ),
        (Some(other), &timer, Err(ModeUnknown)),
        (None, &timer, Ok(SafetyMode::Router)),
        (None, &none, Err(ModeUnknown)),
        (
            None,
            &baseline(json!({"action": "reboot"})),
            Ok(SafetyMode::Router),
        ),
        (
            None,
            &baseline(json!({"active": true})),
            Ok(SafetyMode::Router),
        ),
        (
            None,
            &baseline(json!({"active": false})),
            Ok(SafetyMode::Router),
        ),
        (None, &baseline(json!({"active": "yes"})), Err(ModeUnknown)),
        (
            None,
            &baseline(json!({"action": null, "active": true})),
            Err(ModeUnknown),
        ),
    ];
    for (mode, baseline, expected) in rows {
        assert_eq!(SafetyMode::decide(mode.as_ref(), baseline), expected);
    }
}

/// Todo 32: the typed state reads the timer as the one rule does.
///
/// `action` decides whenever the router sends it, a boolean `active` decides only without
/// one, and an object with neither is not armed.
#[test]
fn the_typed_state_reads_the_timer_by_the_same_rule() {
    for (value, armed) in [
        (json!({"action": "reboot", "time-left": 59_u64}), true),
        (json!({"action": "", "time-left": 0_u64}), false),
        (json!({"action": "reboot", "active": false}), true),
        (json!({"action": "", "active": true}), false),
        (json!({"active": true}), true),
        (json!({"active": false}), false),
        (json!({}), false),
    ] {
        let decoded = serde_json::from_value::<FailSafeState>(value.clone());
        assert!(decoded.is_ok(), "{value}");
        assert_eq!(decoded.unwrap_or_default().armed(), armed, "{value}");
    }
}
