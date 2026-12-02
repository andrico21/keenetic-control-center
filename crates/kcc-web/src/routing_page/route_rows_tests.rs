//! Unit tests of the static route parser: stored shapes, and rows that are not routes.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#![expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]

use core::error::Error;

use kcc_domain::routing::model::{ConfiguredRoute, RouteTableEntry};
use serde_json::{Value, json};

use super::{Family, StaticRoute, prefix};

/// A routing-table row from its JSON.
fn entry(value: Value) -> Result<RouteTableEntry, Box<dyn Error>> {
    Ok(serde_json::from_value(value)?)
}

#[test]
fn stored_static_shapes_parse_back_to_the_same_command() -> Result<(), Box<dyn Error>> {
    for (family, words, stored) in [
        (
            Family::V4,
            json!(["198.51.100.0", "255.255.255.0", "192.0.2.254", "ISP", "7"]),
            "ip route 198.51.100.0 255.255.255.0 192.0.2.254 ISP 7",
        ),
        (
            Family::V4,
            json!(["203.0.113.0", "255.255.255.0", "Wireguard0"]),
            "ip route 203.0.113.0 255.255.255.0 Wireguard0",
        ),
        (
            Family::V4,
            json!(["192.0.2.5", "255.255.255.255", "192.0.2.254", "3"]),
            "ip route 192.0.2.5 255.255.255.255 192.0.2.254 3",
        ),
        (
            Family::V6,
            json!(["2001:db8:7::/64", "ISP", "2001:db8::1"]),
            "ipv6 route 2001:db8:7::/64 ISP 2001:db8::1",
        ),
    ] {
        let row = entry(json!({"static": true, "command": words}))?;
        let route = StaticRoute::from_entry(family, &row).ok_or("a static route")?;
        assert_eq!(route.stored(), stored, "stored form");
        assert!(route.well_formed(), "{stored} is well formed");
    }
    Ok(())
}

#[test]
fn runtime_rows_and_unknown_shapes_are_not_static_routes() -> Result<(), Box<dyn Error>> {
    let runtime = entry(json!({"destination": "0.0.0.0/0", "gateway": "203.0.113.1"}))?;
    assert_eq!(
        StaticRoute::from_entry(Family::V4, &runtime),
        None,
        "runtime"
    );
    let short = entry(json!({"static": true, "command": ["198.51.100.0"]}))?;
    assert_eq!(
        StaticRoute::from_entry(Family::V4, &short),
        None,
        "too short"
    );
    let extra = entry(json!({"static": true, "command": ["2001:db8::/64", "ISP", "9"]}))?;
    assert_eq!(
        StaticRoute::from_entry(Family::V6, &extra),
        None,
        "no IPv6 metric"
    );
    Ok(())
}

#[test]
fn prefixes_must_be_well_formed() {
    assert!(prefix("2001:db8:7::/64").is_some(), "prefix");
    assert!(prefix("2001:db8:7::").is_none(), "no length");
    assert!(prefix("2001:db8:7::/129").is_none(), "too long");
}

/// The route the router keeps, from its members.
fn configured(
    (destination, mask): (&str, Option<&str>),
    (gateway, interface): (Option<&str>, Option<&str>),
    comment: Option<&str>,
) -> ConfiguredRoute {
    let mut route = ConfiguredRoute::default();
    route.destination = destination.to_owned();
    route.mask = mask.map(str::to_owned);
    route.gateway = gateway.map(str::to_owned);
    route.interface = interface.map(str::to_owned);
    route.comment = comment.map(str::to_owned);
    route
}

/// Todo 33: a route the router keeps is the route of the page, shown with its note, and
/// the same route as the one its removal link names, whatever the note says.
#[test]
fn a_configured_route_is_the_route_its_link_names() {
    let kept = configured(
        ("203.0.113.0", Some("255.255.255.0")),
        (Some("192.0.2.254"), Some("Bridge0")),
        Some("route-1"),
    );

    let route = StaticRoute::from_configured(Family::V4, &kept);

    assert_eq!(route.destination(), "203.0.113.0/24");
    assert_eq!(route.comment(), Some("route-1"));
    let linked = StaticRoute::new(
        Family::V4,
        ("203.0.113.0".to_owned(), Some("255.255.255.0".to_owned())),
        (Some("192.0.2.254".to_owned()), Some("Bridge0".to_owned())),
        None,
    );
    assert_eq!(route, linked, "the note is not part of the key");
    let other = StaticRoute::new(
        Family::V4,
        ("203.0.113.0".to_owned(), Some("255.255.255.0".to_owned())),
        (Some("192.0.2.253".to_owned()), Some("Bridge0".to_owned())),
        None,
    );
    assert_ne!(route, other, "another gateway is another route");
}

/// Todo 33: a host route (no mask) is listed, can be named by its link and is planned as a
/// host, not as a network with an empty mask.
#[test]
fn a_host_route_is_well_formed_and_planned_as_a_host() {
    let kept = configured(("198.51.100.7", None), (None, Some("ISP")), None);

    let route = StaticRoute::from_configured(Family::V4, &kept);

    assert!(route.well_formed());
    assert_eq!(route.destination(), "198.51.100.7");
    assert_eq!(route.ipv4().mask, None);
    assert_eq!(route.stored(), "ip route 198.51.100.7 ISP");
}
