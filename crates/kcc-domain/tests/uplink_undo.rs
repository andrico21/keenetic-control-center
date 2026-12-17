//! What a failed connection takes off the station and what it says it left.
//!
//! The compensation removes only what the build set: a description the station held before
//! stays (or is put back), and every outcome the connection can end in carries its own message.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "uplink_support/race.rs"]
mod race;
mod support;
#[path = "uplink_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod uplink_support;

use kcc_domain::wifi::uplink::add::UplinkAddError;
use kcc_i18n::{bundle::MessageKey, keys};
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::{
    race::{connect_while, last_change, slow_router},
    support::{Fixture, PROFILES, TestResult},
    uplink_support::{STATION, complete, connect, holds, lines_received, row, wpa2},
};

/// The description the station held before anybody connected it.
const OWN: &str = "interface WifiMaster0/WifiStation0 description mine-note";

/// The message a connection's outcome carries, or none.
fn said(outcome: &Result<(), UplinkAddError>) -> Option<MessageKey> {
    outcome.as_ref().err().and_then(UplinkAddError::left)
}

/// How many requests a clean connection makes before its `nth` change, counting from 0.
async fn requests_before_change(nth: usize) -> TestResult<u64> {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let outcome = connect(&fixture, &complete(STATION)?).await?;
    let before = fixture
        .handle()
        .request_log()
        .iter()
        .enumerate()
        .filter(|(_, record)| record.commands().next().is_some())
        .nth(nth)
        .map(|(index, _record)| index);
    fixture.shutdown().await?;
    assert!(outcome.is_ok(), "{outcome:?}");
    Ok(u64::try_from(
        before.ok_or("the clean connection has that change")?,
    )?)
}

/// A description the station held before the connection survives a refused line, whichever it
/// is: kept when the connection sets none, put back when the connection overwrote it.
#[tokio::test]
async fn a_failed_connection_keeps_the_description_the_station_held_before() -> TestResult {
    for firmware in PROFILES {
        for (sets, refused) in [
            (false, " ssid"),
            (false, " encryption wpa2"),
            (false, " authentication wpa-psk"),
            (false, "WifiStation0 up"),
            (true, " ssid"),
            (true, " authentication wpa-psk"),
            (true, " description"),
            (true, "WifiStation0 up"),
        ] {
            let faults = FaultInjection::default().fail_parse_matching(refused, 1);
            let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
            assert!(fixture.handle().configure(OWN));
            let spec = if sets {
                complete(STATION)?
            } else {
                wpa2(STATION)?
            };

            let outcome = connect(&fixture, &spec).await?;
            let made = row(&fixture, STATION).await?;
            let kept = holds(&fixture, OWN)?;
            let overwritten = holds(
                &fixture,
                "interface WifiMaster0/WifiStation0 description provider",
            )?;
            fixture.shutdown().await?;

            assert_eq!(
                said(&outcome),
                Some(keys::DOMAINS_UPLINK_REMOVED),
                "{firmware:?} {sets} {refused}: {outcome:?}"
            );
            assert!(!made.is_configured(), "{firmware:?} {sets} {refused}");
            assert!(kept, "{firmware:?} {sets} {refused}: {made:?}");
            assert!(!overwritten, "{firmware:?} {sets} {refused}");
        }
    }
    Ok(())
}

/// A connection that is refused as a whole says nothing of it is on the router.
#[tokio::test]
async fn a_connection_none_of_whose_lines_was_taken_says_it_was_not_made() -> TestResult {
    let faults = FaultInjection::default()
        .fail_parse_matching(" ssid", 1)
        .fail_parse_matching(" encryption wpa2", 1)
        .fail_parse_matching(" authentication wpa-psk", 1);
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;

    let outcome = connect(&fixture, &wpa2(STATION)?).await?;
    fixture.shutdown().await?;

    assert!(
        matches!(&outcome, Err(UplinkAddError::NotCreated { source: _ })),
        "{outcome:?}"
    );
    assert_eq!(said(&outcome), Some(keys::DOMAINS_UPLINK_NOT_MADE));
    Ok(())
}

/// A build that lands only the description is undone like any other: the description the
/// station held is put back, or the one the connection set is cleared, and the outcome never
/// says nothing was made.
#[tokio::test]
async fn a_build_that_lands_only_the_description_is_undone() -> TestResult {
    for held in [false, true] {
        let faults = FaultInjection::default()
            .fail_parse_matching(" ssid", 1)
            .fail_parse_matching(" encryption wpa2", 1)
            .fail_parse_matching(" authentication wpa-psk", 1);
        let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;
        if held {
            assert!(fixture.handle().configure(OWN));
        }

        let outcome = connect(&fixture, &complete(STATION)?).await?;
        let made = row(&fixture, STATION).await?;
        let kept = holds(&fixture, OWN)?;
        fixture.shutdown().await?;

        assert_eq!(
            said(&outcome),
            Some(keys::DOMAINS_UPLINK_REMOVED),
            "{held}: {outcome:?}"
        );
        assert_eq!(kept, held, "{held}: {made:?}");
        assert_eq!(made.description.is_some(), held, "{held}: {made:?}");
    }
    Ok(())
}

/// A removal the router refuses leaves the connection and the outcome says so, with whether the
/// station may be up.
#[tokio::test]
async fn a_connection_that_cannot_be_removed_says_it_stays() -> TestResult {
    for (refused, may_be_up, key) in [
        (
            " authentication wpa-psk",
            false,
            keys::DOMAINS_UPLINK_NOT_REMOVED,
        ),
        ("WifiStation0 up", true, keys::DOMAINS_UPLINK_NOT_REMOVED_UP),
    ] {
        let faults = FaultInjection::default()
            .fail_parse_matching(refused, 1)
            .fail_parse_matching("no interface", 1);
        let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;

        let outcome = connect(&fixture, &wpa2(STATION)?).await?;
        let made = row(&fixture, STATION).await?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(UplinkAddError::NotRemoved { source: _, removal: _, may_be_up: up })
                    if *up == may_be_up
            ),
            "{refused}: {outcome:?}"
        );
        assert_eq!(said(&outcome), Some(key), "{refused}");
        assert!(made.is_configured(), "{refused}: {made:?}");
    }
    Ok(())
}

/// A router that cannot be read after the failure is not asked to remove anything, and the
/// outcome says it is not known what the station holds.
#[tokio::test]
async fn a_router_that_cannot_be_read_after_a_failure_gets_no_removal() -> TestResult {
    for (change, key) in [
        (0, keys::DOMAINS_UPLINK_UNREAD),
        (1, keys::DOMAINS_UPLINK_UNREAD_UP),
    ] {
        let healthy = requests_before_change(change).await?;
        let faults = FaultInjection::default().fail_after_requests(healthy);
        let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;

        let outcome = connect(&fixture, &complete(STATION)?).await?;
        let received = lines_received(&fixture);
        fixture.shutdown().await?;

        assert!(
            matches!(&outcome, Err(UplinkAddError::Unread { source: _, may_be_up }) if *may_be_up == (change == 1)),
            "change {change}: {outcome:?}"
        );
        assert_eq!(said(&outcome), Some(key), "change {change}");
        assert!(
            received
                .iter()
                .all(|line| !line.starts_with("no interface")),
            "change {change}: {received:?}"
        );
    }
    Ok(())
}

/// A station somebody else changed after an enabling that was sent and refused is left alone,
/// and the outcome says it may be up.
#[tokio::test]
async fn a_station_changed_after_a_refused_enabling_is_left_alone_and_may_be_up() -> TestResult {
    let faults = FaultInjection::default().fail_parse_matching("WifiStation0 up", 1);
    let fixture = slow_router(faults).await?;
    let edit = "interface WifiMaster0/WifiStation0 ssid foreign-edit";

    let outcome = connect_while(&fixture, last_change(5), &[edit]).await?;
    let received = lines_received(&fixture);
    let kept = holds(&fixture, edit)?;
    fixture.shutdown().await?;

    assert!(
        matches!(
            &outcome,
            Err(UplinkAddError::NotOurs {
                source: _,
                may_be_up: true
            })
        ),
        "{outcome:?}"
    );
    assert_eq!(said(&outcome), Some(keys::DOMAINS_UPLINK_NOT_OURS_UP));
    assert!(
        received
            .iter()
            .all(|line| !line.starts_with("no interface")),
        "{received:?}"
    );
    assert!(kept);
    Ok(())
}
