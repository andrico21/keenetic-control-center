//! ASSUMED synthetic answers of the monitoring reads.
//!
//! The reads are the channels, the `rrd` series, and the hotspot summary and chart. The capture
//! of a KN-1811 on 5.1.10 holds none of them; the shapes are the ones `kcc_domain::series`
//! documents. A series is keyed by the radio or the client MAC the request names; the attribute
//! and detail of a request do not change the answer.

use serde_json::{Map, Value, json};

/// The number of clients the summary and the per-client series cover.
const CLIENT_COUNT: u8 = 6;

/// Twenty-four samples a minute apart, rising by `step` from `step`.
fn samples(step: u32) -> Value {
    let points: Vec<Value> = (0_u32..24)
        .map(|index| {
            json!({
                "t": 1_700_000_000_u32.saturating_add(index.saturating_mul(60)),
                "v": index.saturating_add(1).saturating_mul(step),
            })
        })
        .collect();
    json!({ "data": points })
}

/// A MAC address of fixture client `suffix`.
fn mac(suffix: u8) -> String {
    format!("02:00:00:00:10:{suffix:02x}")
}

/// `show interface <radio> channels`, keyed by radio.
pub(super) fn channels() -> Value {
    let band_2_4: Vec<Value> = (1_u8..=13)
        .map(|number| json!({"number": number, "dfs": false}))
        .collect();
    let band_5: Vec<Value> = [36_u8, 40, 44, 48, 52, 56]
        .into_iter()
        .map(|number| json!({"number": number, "dfs": number >= 52}))
        .collect();
    json!({ "WifiMaster0": band_2_4, "WifiMaster1": band_5 })
}

/// `show interface wps status`, keyed by station: assumed, no capture of the answer exists.
pub(super) fn wps_status() -> Value {
    json!({
        "WifiMaster0/WifiStation0": {"status": "idle"},
        "WifiMaster1/WifiStation0": {"status": "idle"},
    })
}

/// A series keyed by each radio.
pub(super) fn radio_series(step: u32) -> Value {
    json!({ "WifiMaster0": samples(step), "WifiMaster1": samples(step.saturating_mul(2)) })
}

/// `show ip hotspot <mac> rrd`, keyed by client MAC.
pub(super) fn client_series() -> Value {
    Value::Object(
        (1..=CLIENT_COUNT)
            .map(|suffix| (mac(suffix), samples(u32::from(suffix).saturating_mul(1000))))
            .collect::<Map<String, Value>>(),
    )
}

/// `show ip hotspot summary` and `chart`: one row per client, the busiest last.
pub(super) fn ranking() -> Value {
    let rows: Vec<Value> = (1..=CLIENT_COUNT)
        .map(|suffix| {
            json!({
                "mac": mac(suffix),
                "name": format!("host-{suffix}"),
                "ip": format!("192.0.2.{}", suffix.saturating_add(20)),
                "rxbytes": u32::from(suffix).saturating_mul(100_000),
                "txbytes": u32::from(suffix).saturating_mul(40_000),
            })
        })
        .collect();
    json!({ "host": rows })
}
