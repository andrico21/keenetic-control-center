//! New-device rows read from the real KN-1811 5.1.10 hotspot answer.

use core::error::Error;

use kcc_testkit::log_capture;
use serde_json::{Value, json};

use super::hotspot;
use crate::server_notify::arrivals::Arrivals;

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// The real-shape hotspot fixture (three hosts, one of them unregistered).
fn real() -> Result<Value, serde_json::Error> {
    serde_json::from_str(include_str!(
        "../../../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-hotspot.json"
    ))
}

/// Todo 29: on real-shaped answers a new MAC after the baseline is exactly one arrival.
///
/// The first list is the baseline and yields none; the new unregistered client is named
/// by its DHCP host name, since the router lists an empty name.
#[test]
fn a_new_mac_after_a_real_shaped_baseline_is_one_arrival() -> TestResult {
    let mut arrivals = Arrivals::default();
    let first = real()?;
    arrivals.observe(&hotspot("home", &first).ok_or("first list")?);
    assert_eq!(arrivals.due(1_000), None, "the baseline alerts nothing");

    let mut next = first;
    next.get_mut("host")
        .and_then(Value::as_array_mut)
        .ok_or("host rows")?
        .push(json!({
            "mac": "02:00:00:00:29:09", "ip": "192.0.2.39", "hostname": "host-9", "name": "",
            "interface": {"id": "Bridge0", "name": "Home", "description": ""},
            "registered": false, "access": "permit", "active": true, "link": "up"
        }));
    arrivals.observe(&hotspot("home", &next).ok_or("second list")?);

    let due = arrivals.due(2_000).ok_or("one arrival")?;
    let [device] = due.as_slice() else {
        return Err(format!("one arrival expected: {due:?}").into());
    };
    assert_eq!(device.mac(), "02:00:00:00:29:09");
    assert_eq!(device.name(), Some("host-9"));
    Ok(())
}

/// Todo 29: a row that does not decode is skipped and logged at DEBUG.
///
/// The line names the router and the value-free cause; the other rows still count, and
/// neither the row's MAC nor its name reaches the log.
#[test]
fn an_undecodable_row_is_skipped_and_logged_at_debug() -> TestResult {
    let planted_mac = "02:00:00:00:29:77";
    let planted_name = "planted-name-29";
    let answer = json!({"host": [
        {"mac": "02:00:00:00:29:01", "registered": true},
        {"mac": planted_mac, "hostname": planted_name, "priority": planted_name}
    ]});
    let (captured, _guard) = log_capture::start();

    let rows = hotspot("home", &answer).ok_or("rows")?;

    assert_eq!(rows.len(), 1);
    let lines = captured.lines_at("DEBUG");
    let [line] = lines.as_slice() else {
        return Err(format!("one DEBUG line expected: {lines:?}").into());
    };
    assert!(line.contains("router=home"), "{line}");
    assert!(line.contains("row=1"), "{line}");
    assert!(line.contains("priority"), "{line}");
    let text = captured.text();
    for planted in [planted_mac, planted_name] {
        assert!(!text.contains(planted), "{planted} in the log");
    }
    Ok(())
}

/// Todo 29: an answer with neither a list nor a `host` list (the poller's fallback after a
/// failed read) is no list, so it never becomes the baseline.
#[test]
fn an_answer_without_rows_is_no_list() {
    assert_eq!(hotspot("home", &json!({})), None);
    assert_eq!(hotspot("home", &Value::Null), None);
}
