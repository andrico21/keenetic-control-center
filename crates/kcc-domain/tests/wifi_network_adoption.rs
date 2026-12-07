//! A failed Wi-Fi network addition proves the network is its own only after it has taken the
//! router's state as the one its removal is checked against.
//!
//! The removal's conflict check compares the router with the state the change set last took.
//! Taking it after the ownership was read would swallow a change somebody else made in
//! between, and the removal would delete a network that no longer holds what the addition set.
//! Taking it first, then reading, makes the read see every change made before the adoption and
//! the removal's own check refuse every change made after it.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "wifi_network_race/race.rs"]
mod race;
mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::wifi::network_add::NetworkAddError;
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::{
    race::{add_while, holds, last_change, lines_received, slow_router},
    support::TestResult,
};

/// The lines of the addition, each with the text a refusal of it is matched by, the `nth`
/// `show last-change` of the failing flow that the compensation's adoption makes, and whether
/// the line is the enabling.
///
/// The adoption is the third after a failed build, which two conflict checks precede, and the
/// fifth after a failed enabling, which two checks, the refresh after the build and the
/// enabling's own check precede.
const LINES: [(&str, usize, bool); 7] = [
    ("mws wlan network-5", 3, false),
    (" ssid name", 3, false),
    ("wpa psk", 3, false),
    (" encryption wpa3", 3, false),
    (" bind Bridge0", 3, false),
    (" band all", 3, false),
    ("network-5 enable", 5, true),
];

/// A change of the name, the security and the segment of the network the addition builds.
const EDITS: [&str; 3] = [
    "mws wlan network-5 ssid name foreign-edit",
    "mws wlan network-5 encryption wpa2",
    "mws wlan network-5 bind Bridge1",
];

/// A foreign edit of the network that lands before the compensation has taken the router's
/// state is seen by the read of the network: it is not the one the addition built, so nothing
/// is removed.
///
/// Every line of the addition is refused in turn, and each of the three edits lands as the
/// compensation's `show last-change` is made, before it answers.
#[tokio::test]
async fn a_network_somebody_else_edits_before_the_compensation_takes_its_state_is_left_alone()
-> TestResult {
    for (refused, adoption, enabling) in LINES {
        for edit in EDITS {
            let faults = FaultInjection::default().fail_parse_matching(refused, 1);
            let fixture = slow_router(faults).await?;

            let outcome = add_while(&fixture, last_change(adoption), &[edit]).await?;
            let received = lines_received(&fixture);
            let kept = holds(&fixture, edit)?;
            fixture.shutdown().await?;

            assert!(
                matches!(
                    &outcome,
                    Err(NetworkAddError::NotOurs {
                        source: _,
                        may_be_enabled: _
                    })
                ),
                "{refused} / {edit}: {outcome:?}"
            );
            assert_eq!(
                outcome.as_ref().err().and_then(NetworkAddError::left),
                Some(if enabling {
                    keys::DOMAINS_WIFI_NETWORK_NOT_OURS_ENABLED
                } else {
                    keys::DOMAINS_WIFI_NETWORK_NOT_OURS
                }),
                "{refused} / {edit}"
            );
            assert!(
                received.iter().all(|line| !line.starts_with("no mws wlan")),
                "{refused} / {edit}: {received:?}"
            );
            assert!(kept, "{refused} / {edit}");
        }
    }
    Ok(())
}

/// A foreign edit that lands after the compensation has taken the router's state is refused
/// by the removal's own conflict check: the network stays, with the edit.
///
/// The removal's check is the `show last-change` after the compensation's read of the
/// networks: the fourth of a failed build, the sixth of a failed enabling.
#[tokio::test]
async fn a_network_somebody_else_edits_at_the_removals_own_check_is_not_removed() -> TestResult {
    for (refused, check) in [("wpa psk", 4), ("network-5 enable", 6)] {
        for edit in EDITS {
            let faults = FaultInjection::default().fail_parse_matching(refused, 1);
            let fixture = slow_router(faults).await?;

            let outcome = add_while(&fixture, last_change(check), &[edit]).await?;
            let received = lines_received(&fixture);
            let kept = holds(&fixture, edit)?;
            fixture.shutdown().await?;

            assert!(
                matches!(
                    &outcome,
                    Err(NetworkAddError::NotRemoved { source: _, removal, may_be_enabled: _ })
                        if matches!(**removal, WorkflowError::Conflict { agent: _ })
                ),
                "{refused} / {edit}: {outcome:?}"
            );
            assert!(
                received.iter().all(|line| !line.starts_with("no mws wlan")),
                "{refused} / {edit}: {received:?}"
            );
            assert!(kept, "{refused} / {edit}");
        }
    }
    Ok(())
}
