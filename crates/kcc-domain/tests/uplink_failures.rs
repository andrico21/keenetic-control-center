//! A connection that fails leaves no half-made station: each refused line is followed by the
//! removal of what the build set, and what is left says so.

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

use kcc_domain::wifi::uplink::add::UplinkAddError;
use kcc_i18n::keys;
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::{
    support::{Fixture, PROFILES, TestResult},
    uplink_support::{OTHER, STATION, complete, connect, holds, lines_received, row},
};

/// A refusal of any line of the connection leaves the station as it was.
///
/// Each line is refused in turn. The router runs the rest of a batch, so the station is half
/// made when the failure arrives (a name and no password, or up without a password): what the
/// build set is removed again, and the error says so.
#[tokio::test]
async fn a_refused_line_of_a_connection_leaves_no_half_made_station_behind() -> TestResult {
    for firmware in PROFILES {
        for refused in [
            " ssid",
            " encryption wpa2",
            " authentication wpa-psk",
            " description",
            "WifiStation0 up",
        ] {
            let faults = FaultInjection::default().fail_parse_matching(refused, 1);
            let fixture = Fixture::spawn_with_faults(firmware, faults).await?;

            let outcome = connect(&fixture, &complete(STATION)?).await?;
            let made = row(&fixture, STATION).await?;
            let neighbour = row(&fixture, OTHER).await?;
            let sent = lines_received(&fixture);
            let kept = holds(&fixture, &format!("interface {STATION}"))?;
            fixture.shutdown().await?;

            assert!(
                matches!(outcome, Err(UplinkAddError::Removed { source: _ })),
                "{firmware:?} {refused}: {outcome:?}"
            );
            assert_eq!(
                outcome.as_ref().err().and_then(UplinkAddError::left),
                Some(keys::DOMAINS_UPLINK_REMOVED)
            );
            assert!(
                !made.is_configured(),
                "{firmware:?} {refused}: still holds {made:?}"
            );
            assert!(kept, "{firmware:?} {refused}: the station itself stays");
            assert!(!neighbour.is_configured(), "{firmware:?} {refused}");
            assert!(
                sent.iter()
                    .any(|line| line.starts_with(&format!("no interface {STATION} "))),
                "{firmware:?} {refused}: the compensation clears what the build set: {sent:?}"
            );
        }
    }
    Ok(())
}

/// A password line the router refuses never leaves a station that is up without its key.
#[tokio::test]
async fn a_refused_password_never_leaves_the_station_up_without_its_key() -> TestResult {
    let faults = FaultInjection::default().fail_parse_matching(" authentication wpa-psk", 1);
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;

    let outcome = connect(&fixture, &complete(STATION)?).await?;
    let made = row(&fixture, STATION).await?;
    let sent = lines_received(&fixture);
    fixture.shutdown().await?;

    assert!(outcome.is_err(), "{outcome:?}");
    assert!(!made.up, "{made:?}");
    assert!(
        sent.iter().all(|line| !line.ends_with(" up")),
        "the enabling is never sent after a refused build: {sent:?}"
    );
    Ok(())
}
