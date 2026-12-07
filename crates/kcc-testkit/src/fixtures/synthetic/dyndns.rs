//! Synthetic dynamic DNS fixtures.

use serde_json::{Value, json};

/// The services a 5.1.10 router can update, as `show dyndns updaters` lists them: the service
/// types are the router's own words, the addresses and templates synthetic.
pub(super) fn updaters() -> Value {
    let rows: Vec<Value> = [
        "anydns",
        "desec",
        "dnshome",
        "dnsomatic",
        "duckdns",
        "dyndns",
        "dyndnsfree",
        "dynu",
        "noip",
        "opendns",
        "regru",
        "rucenter",
    ]
    .into_iter()
    .map(|service| {
        json!({
            "type": service,
            "url": format!("https://{service}.example.invalid"),
            "api": format!("https://{service}.example.invalid/update?hostname={{hostname}}&myip={{address}}"),
        })
    })
    .collect();
    json!({ "updater": rows })
}
