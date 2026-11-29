//! Management detection reads `show ip hotspot` in the real KN-1811 5.1.10 shape as
//! bridge evidence, and says at DEBUG why a topology read gave none.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration assertions establish the public topology-classification contract"
)]

mod support;

use std::{fs, path::PathBuf};

use kcc_domain::interfaces::{self, ManagementVerdict};
use kcc_rci::ObjectName;
use kcc_testkit::{
    FakeRouter, FaultInjection, log_capture,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The real-shape hotspot fixture: two connected hosts on `Bridge0` (`192.0.2.31`,
/// `192.0.2.32`) and one offline host without an `interface`.
fn real_hotspot() -> TestResult<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-ip-hotspot.json");
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

/// The topology: `Bridge0` on `192.0.2.0/24`, `Bridge7` on `198.51.100.0/24`, `Bridge8`
/// on `203.0.113.0/24`; no interface owns kcc's loopback address.
fn topology(arp: Value, hotspot: Value) -> [(String, Value); 3] {
    [
        ("ip/arp".to_owned(), arp),
        ("ip/hotspot".to_owned(), hotspot),
        (
            "interface".to_owned(),
            json!({
                "Bridge0":{"id":"Bridge0","type":"Bridge","address":"192.0.2.1","mask":"255.255.255.0"},
                "Bridge7":{"id":"Bridge7","type":"Bridge","address":"198.51.100.1","mask":"255.255.255.0"},
                "Bridge8":{"id":"Bridge8","type":"Bridge","address":"203.0.113.1","mask":"255.255.255.0"}
            }),
        ),
    ]
}

/// The verdict for `name` on a fake serving `fixtures`.
async fn verdict(
    firmware: Firmware,
    fixtures: [(String, Value); 3],
    name: &str,
) -> TestResult<ManagementVerdict> {
    let fixture = Fixture::spawn_with_show(firmware, fixtures).await?;
    let object = ObjectName::try_from(name.to_owned())?;
    let found = interfaces::detect_management(fixture.context(), &object).await?;
    fixture.shutdown().await?;
    Ok(found)
}

/// Todo 29: a bridge whose only evidence is a real-shaped hotspot row (an `interface`
/// object inside a `{"host":[...]}` answer) is the management bridge.
///
/// ARP lists only a host on another bridge, so without the hotspot rows the bridge would
/// read as not carrying kcc's connection.
#[tokio::test]
async fn a_real_shaped_hotspot_row_is_management_evidence() -> TestResult {
    for firmware in PROFILES {
        let arp = json!([{"ip":"203.0.113.25","interface":"Bridge8","state":"REACHABLE"}]);
        let found = verdict(firmware, topology(arp, real_hotspot()?), "Bridge0").await?;
        assert_eq!(found, ManagementVerdict::Management, "{firmware:?}");
    }
    Ok(())
}

/// Todo 29: an ARP row carrying both `address` and `ip` is still ARP evidence.
///
/// The row puts a host on `Bridge0`; the hotspot lists only a host on `Bridge8`, so
/// losing the ARP list would make `Bridge0` read as not carrying kcc's connection.
#[tokio::test]
async fn an_arp_row_with_both_address_spellings_is_evidence() -> TestResult {
    let arp = json!([{"ip":"192.0.2.44","address":"192.0.2.44","interface":"Bridge0"}]);
    let hotspot = json!({"host":[{"mac":"02:00:00:00:29:51","ip":"203.0.113.47",
        "interface":{"id":"Bridge8","name":"Home","description":""},"active":true}]});
    for firmware in PROFILES {
        let found = verdict(firmware, topology(arp.clone(), hotspot.clone()), "Bridge0").await?;
        assert_eq!(found, ManagementVerdict::Management, "{firmware:?}");
    }
    Ok(())
}

/// Todo 29: a previous-shape (bare list) hotspot row stays evidence when a field the
/// evidence does not use is ill-typed.
#[tokio::test]
async fn a_bare_hotspot_row_with_an_unrelated_bad_field_is_evidence() -> TestResult {
    let arp = json!([{"ip":"203.0.113.25","interface":"Bridge8"}]);
    let hotspot = json!([{"mac":"02:00:00:00:29:53","ip":"192.0.2.45","interface":"Bridge0",
        "priority":"x"}]);
    for firmware in PROFILES {
        let found = verdict(firmware, topology(arp.clone(), hotspot.clone()), "Bridge0").await?;
        assert_eq!(found, ManagementVerdict::Management, "{firmware:?}");
    }
    Ok(())
}

/// Todo 29: a real-shaped `{"host":[...]}` row stays evidence when fields the evidence
/// does not use are ill-typed.
#[tokio::test]
async fn a_real_shaped_hotspot_row_with_unrelated_bad_fields_is_evidence() -> TestResult {
    let arp = json!([{"ip":"203.0.113.25","interface":"Bridge8"}]);
    let hotspot = json!({"host":[{"mac":"02:00:00:00:29:54","ip":"192.0.2.46",
        "interface":{"id":"Bridge0","name":"Home","description":""},
        "priority":"x","rssi":99_999_i32,"rxbytes":"x","active":true}]});
    for firmware in PROFILES {
        let found = verdict(firmware, topology(arp.clone(), hotspot.clone()), "Bridge0").await?;
        assert_eq!(found, ManagementVerdict::Management, "{firmware:?}");
    }
    Ok(())
}

/// Todo 29: real-shaped hotspot rows elsewhere give the verdict ARP rows give.
///
/// With an empty ARP table, the hotspot rows on `Bridge0` make `Bridge7` `NotManagement`,
/// as ARP rows with the same content do; the offline host adds no evidence.
#[tokio::test]
async fn real_shaped_hotspot_rows_elsewhere_are_not_management_like_arp_rows() -> TestResult {
    let same_in_arp = json!([
        {"ip":"192.0.2.31","interface":"Bridge0","state":"REACHABLE"},
        {"ip":"192.0.2.32","interface":"Bridge0","state":"REACHABLE"}
    ]);
    for firmware in PROFILES {
        let from_hotspot =
            verdict(firmware, topology(json!([]), real_hotspot()?), "Bridge7").await?;
        let from_arp = verdict(
            firmware,
            topology(same_in_arp.clone(), json!([])),
            "Bridge7",
        )
        .await?;
        assert_eq!(
            from_hotspot,
            ManagementVerdict::NotManagement,
            "{firmware:?}"
        );
        assert_eq!(from_hotspot, from_arp, "{firmware:?}");
    }
    Ok(())
}

/// Todo 29: hotspot rows without an `interface` (offline hosts) are no evidence.
///
/// Even with an address inside the bridge's network the bridge stays undecided and fails
/// closed to management.
#[tokio::test]
async fn offline_hotspot_rows_are_no_evidence() -> TestResult {
    let offline = json!({"host":[
        {"mac":"02:00:00:00:29:01","ip":"198.51.100.40","hostname":"host-1","registered":true,"active":false},
        {"mac":"02:00:00:00:29:02","ip":"0.0.0.0","hostname":"host-2","registered":true,"active":false}
    ]});
    for firmware in PROFILES {
        let found = verdict(firmware, topology(json!([]), offline.clone()), "Bridge7").await?;
        assert_eq!(found, ManagementVerdict::Management, "{firmware:?}");
    }
    Ok(())
}

/// Todo 29: a hotspot answer that does not decode logs one DEBUG line naming the
/// resource and the value-free cause; the planted MAC and name never reach the log.
#[tokio::test]
async fn an_unreadable_hotspot_answer_is_logged_at_debug_without_values() -> TestResult {
    let planted_mac = "02:00:00:00:29:77";
    let planted_name = "planted-name-29";
    let broken = json!({"host":[{"mac":planted_mac,"address":"192.0.2.77","hostname":planted_name,
        "interface":{"id":"Bridge0"},"ip":planted_name}]});
    for firmware in PROFILES {
        let (captured, _guard) = log_capture::start();
        let found = verdict(firmware, topology(json!([]), broken.clone()), "Bridge7").await?;
        assert_eq!(
            found,
            ManagementVerdict::Management,
            "{firmware:?}: no evidence"
        );
        let lines: Vec<String> = captured
            .lines_at("DEBUG")
            .into_iter()
            .filter(|line| line.contains("management evidence unavailable"))
            .collect();
        let [line] = lines.as_slice() else {
            return Err(format!("{firmware:?}: one line expected: {lines:?}").into());
        };
        assert!(line.contains("resource=show ip hotspot"), "{line}");
        assert!(line.contains("$[0].ip"), "{line}");
        let text = captured.text();
        for planted in [planted_mac, planted_name, "192.0.2.77"] {
            assert!(!text.contains(planted), "{planted} in the log");
        }
    }
    Ok(())
}

/// Todo 29: a failed hotspot read logs one DEBUG line with the request's cause and the
/// detection still answers from the other evidence.
#[tokio::test]
async fn a_failed_hotspot_read_is_logged_at_debug() -> TestResult {
    for firmware in PROFILES {
        let (captured, _guard) = log_capture::start();
        let builder = topology(json!([]), real_hotspot()?).into_iter().fold(
            FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
                .faults(FaultInjection::default().fail_read_matching("show/ip/hotspot", 100)),
            |builder, (path, value)| builder.show_fixture(path, value),
        );
        let fixture = Fixture::spawn_builder(builder, None).await?;
        let object = ObjectName::try_from("Bridge7".to_owned())?;
        let found = interfaces::detect_management(fixture.context(), &object).await?;
        fixture.shutdown().await?;
        assert_eq!(
            found,
            ManagementVerdict::Management,
            "{firmware:?}: no evidence"
        );
        let lines: Vec<String> = captured
            .lines_at("DEBUG")
            .into_iter()
            .filter(|line| {
                line.contains("management evidence unavailable")
                    && line.contains("resource=show ip hotspot")
            })
            .collect();
        let [line] = lines.as_slice() else {
            return Err(format!("{firmware:?}: one line expected: {lines:?}").into());
        };
        assert!(line.contains("cause="), "{line}");
    }
    Ok(())
}
