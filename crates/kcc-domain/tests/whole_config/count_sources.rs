//! (C) Where the expected number of items of each table read comes from.

use kcc_domain::vpn_clients::tunnel::TunnelKind;
use kcc_testkit::capture::replay::Replay;
use serde_json::Value;

/// Where the expected number of items comes from.
#[derive(Clone, Copy)]
pub(crate) enum Expected {
    /// The members at the pointer of the `show rc` tree.
    Rc(&'static str),
    /// The members at the pointer `.1` of the captured item `.0`.
    Item(&'static str, &'static str),
    /// The interfaces of the tree whose name starts with the prefix.
    Interfaces(&'static str),
    /// The top-level lines of the running configuration that start with the words.
    Config(&'static str),
    /// The interfaces of `show interface` of a type a connection can be (the Internet
    /// connections page's kinds).
    Connections,
    /// The Wi-Fi radios of the tree: `WifiMaster` interfaces without a slash.
    Radios,
    /// The tunnel connections of the tree: interfaces named by a kind's prefix and a number,
    /// WireGuard connections excepted (their own read lists them).
    Tunnels,
    /// The Wi-Fi uplink stations of `show interface`: the rows of type `WifiStation`.
    Stations,
}

/// One table read: its registry key (`DomainId/op`, a `#` suffix tells the counts of one
/// read apart), the pointer of its rows in the read's JSON, and where the expected count
/// comes from.
pub(crate) const READS: &[(&str, &str, Expected)] = &[
    ("RouterUsers/list", "", Expected::Rc("/user")),
    ("Schedules/list", "", Expected::Rc("/schedule")),
    ("Dhcp/static_leases", "", Expected::Rc("/ip/dhcp/host")),
    ("Dhcp/pools", "", Expected::Config("ip dhcp pool ")),
    (
        "Dhcp/bindings",
        "",
        Expected::Item("show-ip-dhcp-bindings", "/lease"),
    ),
    ("Dhcp/neighbours", "", Expected::Item("show-ip-arp", "")),
    (
        "Clients/list",
        "",
        Expected::Item("show-ip-hotspot", "/host"),
    ),
    (
        "Clients/speed_limits",
        "/hosts",
        Expected::Rc("/ip/traffic-shape/host"),
    ),
    ("Policies/list", "", Expected::Rc("/ip/policy")),
    ("Nat/forwards", "", Expected::Rc("/ip/static")),
    ("Nat/interfaces", "", Expected::Rc("/ip/nat")),
    ("Nat/sessions", "/total", Expected::Item("show-ip-nat", "")),
    (
        "Routing/ipv4_routes",
        "",
        Expected::Item("show-ip-route", ""),
    ),
    (
        "Routing/ipv6_routes",
        "",
        Expected::Item("show-ipv6-route", "/route6"),
    ),
    ("Firewall/access_lists", "", Expected::Rc("/access-list")),
    (
        "Firewall/upnp_redirects",
        "",
        Expected::Item("show-upnp-redirect", "/entry"),
    ),
    (
        "Firewall/upnp_pinholes",
        "",
        Expected::Item("show-upnp-pinhole", "/entry"),
    ),
    (
        "Firewall/ipv6_access_lists",
        "/lists",
        Expected::Config("ipv6 access-list "),
    ),
    ("Nat/ipv6_pinholes", "", Expected::Config("ipv6 static ")),
    (
        "VpnClients/interfaces",
        "",
        Expected::Interfaces("Wireguard"),
    ),
    ("VpnClients/tunnels", "", Expected::Tunnels),
    (
        "Dns/running_configuration#lists",
        "/object-group/fqdn",
        Expected::Rc("/object-group/fqdn"),
    ),
    (
        "Dns/running_configuration#routes",
        "/dns-proxy/route",
        Expected::Rc("/dns-proxy/route"),
    ),
    (
        "Dns/running_configuration#name_servers",
        "/ip/name-server",
        Expected::Rc("/ip/name-server"),
    ),
    (
        "Dns/running_configuration#static_records",
        "/ip/host",
        Expected::Rc("/ip/host"),
    ),
    ("Services/list", "", Expected::Rc("/service")),
    ("Interfaces/list", "", Expected::Item("show-interface", "")),
    ("Wan/connections", "", Expected::Connections),
    ("Wifi/radios", "", Expected::Radios),
    ("Wifi/uplinks", "", Expected::Stations),
    (
        "Wifi/stations",
        "",
        Expected::Item("show-associations", "/station"),
    ),
    ("Mesh/members", "", Expected::Item("show-mws-member", "")),
    (
        "Mesh/associations",
        "",
        Expected::Item("show-mws-associations", "/station"),
    ),
    ("Storage/media", "", Expected::Item("show-media", "")),
    ("Storage/usb", "", Expected::Item("show-usb", "/device")),
];

/// The `type` values of the interfaces the Internet connections read keeps.
const CONNECTION_TYPES: [&str; 6] = [
    "gigabitethernet",
    "ethernet",
    "ipoe",
    "pppoe",
    "l2tp",
    "pptp",
];

/// The rows of an answer: an array's elements, an object's values.
fn rows_of(value: &Value) -> Vec<&Value> {
    match value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(members) => members.values().collect(),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Vec::new(),
    }
}

/// The number of items at `pointer` of `value`: an array's length, an object's members, a
/// number's value (a `total`), none when absent.
pub(crate) fn count(value: &Value, pointer: &str) -> usize {
    match value.pointer(pointer) {
        Some(Value::Array(rows)) => rows.len(),
        Some(Value::Object(members)) => members.len(),
        Some(Value::Null) | None => 0,
        Some(Value::Number(number)) => number
            .as_u64()
            .and_then(|total| usize::try_from(total).ok())
            .unwrap_or_default(),
        Some(Value::Bool(_) | Value::String(_)) => 1,
    }
}

/// Whether `value` holds nothing: null, an empty text, list or object, or an object whose
/// members all hold nothing.
fn empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.iter().all(empty),
        Value::Object(members) => members.values().all(empty),
        Value::Bool(_) | Value::Number(_) => false,
    }
}

/// The number of rows at `pointer` of `value` that hold no value at all: a row the read
/// kept but decoded to nothing, such as a configured rule whose members it did not read.
///
/// Only the items of a list can be blank: a row of an object is named by its key (a domain
/// list with no description and no entries is an empty object keyed by its name), so the
/// key is its value.
pub(crate) fn blank_rows(value: &Value, pointer: &str) -> usize {
    match value.pointer(pointer) {
        Some(Value::Array(items)) => items
            .iter()
            .filter(|row| row.is_object() && empty(row))
            .count(),
        Some(_) | None => 0,
    }
}

/// The expected count of `expected` in `replay`.
pub(crate) fn expected(replay: &Replay, rc: &Value, expected: Expected) -> usize {
    match expected {
        Expected::Rc(pointer) => count(rc, pointer),
        Expected::Item(item, pointer) => replay.json(item).map_or(0, |value| count(value, pointer)),
        Expected::Config(words) => replay.running_config().map_or(0, |text| {
            text.lines().filter(|line| line.starts_with(words)).count()
        }),
        Expected::Connections => replay.json("show-interface").map_or(0, |interfaces| {
            rows_of(interfaces)
                .into_iter()
                .filter(|row| {
                    row.get("type").and_then(Value::as_str).is_some_and(|kind| {
                        CONNECTION_TYPES.contains(&kind.to_ascii_lowercase().as_str())
                    })
                })
                .count()
        }),
        Expected::Radios => rc
            .get("interface")
            .and_then(Value::as_object)
            .map_or(0, |members| {
                members
                    .keys()
                    .filter(|name| name.starts_with("WifiMaster") && !name.contains('/'))
                    .count()
            }),
        Expected::Stations => replay.json("show-interface").map_or(0, |interfaces| {
            rows_of(interfaces)
                .into_iter()
                .filter(|row| {
                    row.get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|kind| kind.eq_ignore_ascii_case("WifiStation"))
                })
                .count()
        }),
        Expected::Tunnels => rc
            .get("interface")
            .and_then(Value::as_object)
            .map_or(0, |members| {
                members
                    .keys()
                    .filter(|name| {
                        TunnelKind::ALL
                            .iter()
                            .any(|kind| *kind != TunnelKind::WireGuard && kind.names(name))
                    })
                    .count()
            }),
        Expected::Interfaces(prefix) => {
            rc.get("interface")
                .and_then(Value::as_object)
                .map_or(0, |members| {
                    members
                        .keys()
                        .filter(|name| name.starts_with(prefix))
                        .count()
                })
        }
    }
}
