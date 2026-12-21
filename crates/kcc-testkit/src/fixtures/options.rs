//! Synthetic system option reads shared by every model profile.
//!
//! They have the shape a KN-1811 on 5.1.10 answers: the LED and button maps, the conntrack
//! lockout and the link groups of the Ethernet ports. The maps belong to the hardware, so
//! another model's differ on a real router; the fixtures are marked assumed for every other
//! model. The operating mode is not seeded: a router that reports none is what the fail-safe
//! choice between the timer and a scheduled reboot is tested against, so a test that needs it
//! supplies it (`migration::Fixture::mode`, `show_fixture("system/mode", ..)`).

use serde_json::{Map, Value, json};

/// Adds the option reads to a model seed.
pub(super) fn enrich(root: &mut Map<String, Value>) {
    let fixtures = [
        (
            "ip/conntrack/lockout",
            json!({
                "active": false,
                "enabled": true,
                "max-size": 0x4000_u32,
                "time-left": 0_u8,
                "usage": {"public": 0_u8},
            }),
        ),
        (
            "led/bindings",
            json!({"binding": [
                led("FN_1", 0, "SelectedWan", true),
                led("FN_2", 1, "UpdatesAvailable", true),
                led("SYS", 2, "SystemStatus", false),
            ]}),
        ),
        (
            "led/controls",
            json!({"control": {
                "BackupWan": control(0, true),
                "SelectedWan": control(1, true),
                "UpdatesAvailable": control(2, true),
                "SystemStatus": control(3, false),
            }, "shutdown": ["all", "back", "front"]}),
        ),
        (
            "button/bindings",
            json!({"binding": [
                button("FN1", "click", 0, "WifiToggle", false),
                button("FN1", "hold", 1, "WpsStartMainAp", false),
                button("RESET", "hold", 2, "FactoryReset", true),
            ]}),
        ),
        (
            "button/handlers",
            json!({"handler": {
                "WifiToggle": handler(false),
                "WpsStartMainAp": handler(false),
                "Reboot": handler(true),
                "FactoryReset": handler(true),
            }}),
        ),
    ];
    for (key, value) in fixtures {
        drop(root.insert(key.to_owned(), value));
    }
    // The captured 5.2.2 router answered the counters of the HTTP, SSH and Telnet policies and
    // `not-found` for the FTP and VPN server ones, which therefore have no fixture.
    for service in ["http", "ssh", "telnet"] {
        drop(root.insert(
            format!("ip/{service}/lockout-policy"),
            json!({
                "current-blocked": 0_u8,
                "current-quarantine": 0_u8,
                "total-blocked": 0_u8,
                "total-blocked-per-hour": 0_u8,
            }),
        ));
    }
    if let Some(interfaces) = root.get_mut("interface").and_then(Value::as_object_mut) {
        link_groups(interfaces);
    }
}

/// One LED row.
fn led(name: &str, index: u8, control: &str, configurable: bool) -> Value {
    json!({
        "led": name,
        "index": index,
        "active_control": control,
        "default_control": control,
        "user_configurable": configurable,
    })
}

/// One LED control.
fn control(index: u8, configurable: bool) -> Value {
    json!({
        "index": index,
        "owner": "module-1",
        "short_description": "Synthetic control description.",
        "user_configurable": configurable,
    })
}

/// One button press row.
fn button(name: &str, action: &str, index: u8, handler: &str, protected: bool) -> Value {
    json!({
        "button": name,
        "action": action,
        "index": index,
        "active_handler": handler,
        "default_handler": handler,
        "protected": protected,
    })
}

/// One button handler.
fn handler(protected: bool) -> Value {
    json!({
        "protected": protected,
        "short_description": "Synthetic handler description.",
        "switch_related": false,
    })
}

/// Marks the first two Ethernet ports as able to join one link group and the others not.
fn link_groups(interfaces: &mut Map<String, Value>) {
    let mut ports = 0_u8;
    for fields in interfaces
        .values_mut()
        .filter_map(Value::as_object_mut)
        .filter(|fields| fields.get("type").and_then(Value::as_str) == Some("Port"))
    {
        let group = if ports < 2 {
            json!({"supported": true, "enabled": false, "group-id": 1_u8, "master": ports == 0})
        } else {
            json!({"supported": false})
        };
        drop(fields.insert("link-group".to_owned(), group));
        ports = ports.saturating_add(1);
    }
}
