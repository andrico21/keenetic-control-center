//! A router whose Ethernet ports sit behind VLANs, as a real KN-1811 on 5.1.10 lists them.
//!
//! `show interface` keys the Ethernet port rows by number and names them in `id`, and the
//! bridges include VLAN interfaces and access points, never a port: the topology reads no
//! port into the bridge that carries kcc's own connection. The committed fixtures include
//! their ports directly, which hides everything that depends on this shape.

use serde_json::{Map, Value, json};

use crate::FaultInjection;

/// The Ethernet ports of the listing.
const PORTS: u8 = 6;

/// The `show interface` answer: six Ethernet ports keyed by number (the first two can join a
/// link group) and `Bridge0`, which owns the address kcc reaches the fake on.
#[inline]
#[must_use]
pub fn listing() -> Value {
    let mut rows = Map::new();
    for number in 0..PORTS {
        let group = if number < 2 {
            json!({"supported": true, "enabled": false, "group-id": 1_u8, "master": number == 0})
        } else {
            json!({"supported": false})
        };
        drop(rows.insert(
            number.to_string(),
            json!({
                "id": format!("GigabitEthernet0/{number}"),
                "interface-name": number.to_string(),
                "type": "Port",
                "link": "up",
                "state": "up",
                "link-group": group,
            }),
        ));
    }
    drop(rows.insert(
        "Bridge0".to_owned(),
        json!({
            "id": "Bridge0",
            "interface-name": "Home",
            "type": "Bridge",
            "link": "up",
            "state": "up",
            "address": "127.0.0.1",
            "mask": "255.255.255.0",
        }),
    ));
    Value::Object(rows)
}

/// The configuration answer that lists only VLAN and access point interfaces in `Bridge0`.
#[inline]
#[must_use]
pub fn faults() -> FaultInjection {
    FaultInjection::default().rc_override(
        "/interface/Bridge0/include",
        json!([
            {"interface": "GigabitEthernet0/Vlan1"},
            {"interface": "WifiMaster0/AccessPoint0"},
        ]),
    )
}
