//! Unit tests of the snapshot helpers: WAN interface selection and the client count.

use serde_json::json;

use super::{count_clients, wan_interface_ids};

/// Only interfaces flagged `global` or `defaultgw` get counters, in either response shape.
#[test]
fn wan_interfaces_are_the_global_and_default_gateway_ones() {
    let keyed = json!({
        "Bridge0": {"id": "Bridge0", "global": false},
        "ISP": {"id": "ISP", "global": true, "defaultgw": true},
        "PPPoE0": {"id": "PPPoE0", "defaultgw": true},
        "Wireguard0": {"id": "Wireguard0"}
    });
    assert_eq!(wan_interface_ids(&keyed), ["ISP", "PPPoE0"], "object form");
    let listed = json!([{"id": "GigabitEthernet1", "global": true}, {"id": "Bridge0"}]);
    assert_eq!(
        wan_interface_ids(&listed),
        ["GigabitEthernet1"],
        "array form"
    );
    assert!(wan_interface_ids(&json!(null)).is_empty(), "absent");
}

/// Todo 29: the dashboard counts the rows of the real `{"host":[...]}` answer, the
/// items of a bare list, and nothing for any other answer.
#[test]
fn clients_are_the_rows_of_the_host_list() {
    let real = json!({"host": [
        {"mac": "02:00:00:00:29:01", "interface": {"id": "Bridge0"}},
        {"mac": "02:00:00:00:29:02", "interface": {"id": "Bridge0"}},
        {"mac": "02:00:00:00:29:03"}
    ]});
    assert_eq!(count_clients(&real), 3, "real shape");
    let listed = json!([{"mac": "02:00:00:00:29:01"}, {"mac": "02:00:00:00:29:02"}]);
    assert_eq!(count_clients(&listed), 2, "bare list");
    for other in [json!({}), json!({"host": {}}), json!(null), json!("host")] {
        assert_eq!(count_clients(&other), 0, "{other}");
    }
}
