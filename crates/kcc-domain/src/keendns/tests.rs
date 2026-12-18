//! Which KeenDNS name kcc reaches the router by, and which name the router has booked.

use serde_json::json;

use super::{KeenDnsState, name::reached_by};

/// W4-11: releasing the name kcc reaches the router by is a management change; any
/// other name, an address or a name that only shares letters with it is not.
#[test]
fn the_name_kcc_reaches_the_router_by_is_management() {
    for (host, expected) in [
        (Some("home.example.net"), true),
        (Some("home.example.net."), true),
        (Some("admin.home.example.net"), true),
        (Some("myhome.example.net"), false),
        (Some("other.example.net"), false),
        (Some("203.0.113.7"), false),
        (None, false),
    ] {
        assert_eq!(reached_by(host, "home.example.net"), expected, "{host:?}");
    }
}

/// The booked name is the label under its domain (5.1.10) or the full name (other
/// firmware); an empty `booked` text means none, whatever `name` still holds.
#[test]
fn a_name_is_booked_unless_the_router_says_it_is_not() {
    for (answer, expected) in [
        (
            json!({"name": "host-1", "domain": "example.invalid", "booked": "host-1"}),
            Some("host-1.example.invalid"),
        ),
        (
            json!({"name": "host-1.example.invalid"}),
            Some("host-1.example.invalid"),
        ),
        (
            json!({"name": "host-1", "domain": "example.invalid", "booked": ""}),
            None,
        ),
        (json!({"name": "", "booked": true}), None),
        (json!({}), None),
    ] {
        let state = KeenDnsState::from_answer("router", &answer);
        let booked = state.map(|found| found.booked_name());
        assert_eq!(booked.ok().flatten().as_deref(), expected, "{answer}");
    }
}
