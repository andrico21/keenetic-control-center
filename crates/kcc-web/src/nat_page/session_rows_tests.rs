//! Unit tests of the active connection rows: endpoints sort by address, then port, and a
//! row reads the router's fields and the older names.
#![expect(
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code is not rendered API documentation and asserts in its results"
)]

use kcc_domain::nat::model::NatSession;
use serde_json::{Value, json};

use super::{Session, endpoint_key};
use crate::table::rows::SortKey;

/// The connection of the router row `row`.
fn session(row: Value) -> Result<Session, serde_json::Error> {
    serde_json::from_value::<NatSession>(row).map(|nat| Session::from_row(&nat))
}

/// Todo 17: a reply between the original endpoints is no translation, and a row with the
/// older field names still shows its endpoints and byte counts.
#[test]
fn an_untranslated_row_shows_no_translation_and_older_names_still_read()
-> Result<(), serde_json::Error> {
    let direct = session(json!({
        "protocol": "udp", "src": "192.0.2.5", "sport": 5353_u16, "dst": "192.0.2.6",
        "dport": 53_u16, "src-out": "192.0.2.6", "sport-out": 53_u16,
        "dst-out": "192.0.2.5", "dport-out": 5353_u16, "bytes": "70", "bytes-out": 130_u64
    }))?;
    assert_eq!(direct.source(), Some("192.0.2.5:5353"));
    assert_eq!(direct.destination(), Some("192.0.2.6:53"));
    assert_eq!(direct.translated(), None);
    assert_eq!((direct.sent(), direct.received()), (Some(70), Some(130)));
    let older = session(json!({
        "source": "192.0.2.7", "source-port": 1_u16, "destination": "203.0.113.7",
        "destination-port": 2_u16, "translated-address": "198.51.100.7",
        "translated-port": 3_u16, "rxbytes": 4_u64, "txbytes": 5_u64
    }))?;
    assert_eq!(older.source(), Some("192.0.2.7:1"));
    assert_eq!(older.destination(), Some("203.0.113.7:2"));
    assert_eq!(older.translated(), Some("198.51.100.7:3"));
    assert_eq!((older.sent(), older.received()), (Some(5), Some(4)));
    Ok(())
}

#[test]
fn ipv4_endpoints_sort_by_address_then_port_and_other_forms_as_text() {
    let low = endpoint_key(Some("192.0.2.20:10000"));
    let high = endpoint_key(Some("192.0.2.100:80"));
    assert!(low < high, "192.0.2.20 sorts before 192.0.2.100");
    let http = endpoint_key(Some("192.0.2.20:80"));
    let https = endpoint_key(Some("192.0.2.20:443"));
    assert!(http < https, "the same address sorts by port");
    assert_eq!(
        endpoint_key(Some("2001:db8::1")),
        SortKey::text("2001:db8::1"),
        "another form sorts as text"
    );
    assert_eq!(
        endpoint_key(None),
        SortKey::Missing,
        "a missing endpoint sorts last"
    );
}
