//! The keywords of a connection are matched without regard to letter case, and a plan carries
//! the read-backs of the stations beside the one it changes.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;
#[path = "uplink_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod uplink_support;

use kcc_domain::wifi::uplink::{self, WpsDirection, spec::UplinkSecurity};
use kcc_testkit::model::Firmware;
use serde_json::json;

use crate::{
    support::{Fixture, PROFILES, TestResult},
    uplink_support::{OTHER, STATION, wpa2},
};

/// A security or a direction is the same word in any letter case, on every surface that parses
/// one, and a word that is none is refused.
#[test]
fn security_and_direction_words_match_in_any_letter_case() {
    for (word, security) in [
        ("WPA2", Some(UplinkSecurity::Wpa2)),
        ("Wpa3", Some(UplinkSecurity::Wpa3)),
        ("OWE", Some(UplinkSecurity::Owe)),
        ("Open", Some(UplinkSecurity::Open)),
        ("wep", None),
        ("", None),
    ] {
        assert_eq!(UplinkSecurity::from_word(word), security, "{word:?}");
    }
    assert_eq!(WpsDirection::from_word("SEND"), Some(WpsDirection::Send));
    assert_eq!(
        WpsDirection::from_word("Receive"),
        Some(WpsDirection::Receive)
    );
    assert_eq!(WpsDirection::from_word("both"), None);
}

/// A connection and a removal are read back against the stations that hold a connection beside
/// the one they change; a station that holds none is no neighbour to keep.
#[tokio::test]
async fn a_plan_carries_the_read_backs_of_the_stations_beside_it() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure(&format!("interface {OTHER} ssid ssid-9"))
        );
        assert!(
            fixture
                .handle()
                .configure(&format!("interface {STATION} ssid ssid-5"))
        );

        let forget = uplink::plan_forget(fixture.context(), STATION).await?;
        assert!(
            fixture
                .handle()
                .configure(&format!("no interface {STATION} ssid"))
        );
        let connect = uplink::plan_connect(fixture.context(), &wpa2(STATION)?).await?;
        fixture.shutdown().await?;

        for (what, plan) in [("forget", forget), ("connect", connect)] {
            let beside: Vec<_> = plan
                .verify
                .iter()
                .filter(|check| check.expected == json!(["interface", OTHER]))
                .map(|check| format!("{:?}", check.predicate))
                .collect();
            assert!(
                !beside.is_empty() && beside.iter().all(|word| word == "Some(ConfigCommand)"),
                "{firmware:?} {what}: {beside:?}"
            );
            assert!(
                plan.verify
                    .iter()
                    .all(|check| check.expected != json!(["interface", STATION])),
                "{firmware:?} {what}: the station itself is no neighbour"
            );
        }
    }
    Ok(())
}

/// The stations beside the one a plan changes are only the ones that hold a connection.
#[tokio::test]
async fn a_station_that_holds_nothing_is_no_neighbour() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("interface {STATION} ssid ssid-5"))
    );

    let forget = uplink::plan_forget(fixture.context(), STATION).await?;
    fixture.shutdown().await?;

    assert!(
        forget
            .verify
            .iter()
            .all(|check| check.expected != json!(["interface", OTHER])),
        "{:?}",
        forget.verify
    );
    Ok(())
}

/// The password is read back as stored and different from before by the build, and as still
/// stored by the enabling, which repeats everything the build set; an open network has neither.
#[tokio::test]
async fn the_password_is_read_back_by_the_build_and_held_by_the_enabling() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let spec = wpa2(STATION)?;
    let wpa2_plan = uplink::plan_connect(fixture.context(), &spec).await?;
    let mut open = spec.clone();
    open.security = UplinkSecurity::Open;
    open.password = None;
    let open_plan = uplink::plan_connect(fixture.context(), &open).await?;
    fixture.shutdown().await?;

    let count = |plan: &kcc_domain::ChangeOp, wanted: &str| {
        plan.verify
            .iter()
            .filter(|check| format!("{:?}", check.predicate) == wanted)
            .count()
    };
    assert_eq!(count(&wpa2_plan, "Some(ConfigSecretReplaced)"), 1);
    assert_eq!(count(&wpa2_plan, "Some(ConfigSecret)"), 1);
    assert_eq!(count(&open_plan, "Some(ConfigSecretReplaced)"), 0);
    assert_eq!(count(&open_plan, "Some(ConfigSecret)"), 0);
    let ssid_checks = wpa2_plan
        .verify
        .iter()
        .filter(|check| {
            check
                .expected
                .as_array()
                .is_some_and(|words| words.iter().any(|word| word == "ssid"))
        })
        .count();
    assert_eq!(
        ssid_checks, 2,
        "the build reads the line back and the enabling again"
    );
    Ok(())
}
