//! The compensation of a failed Wi-Fi network addition removes only a network that holds what the
//! addition set.
//!
//! Somebody else may create a network of the same id, or change the one the addition built,
//! while the addition prepares (the startup configuration is backed up first) or between its
//! two changes. An addition whose own preparation is refused as a conflict sent nothing, and
//! a network that is not the one the addition built is left alone.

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
use kcc_domain::wifi::{self, network_add::NetworkAddError};
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::{
    race::{Moment, add_while, holds, last_change, lines_received, slow_router},
    support::TestResult,
};

/// The lines of a network somebody else creates under the id the addition wants.
const FOREIGN: [&str; 4] = [
    "mws wlan network-5",
    "mws wlan network-5 ssid name foreign-5",
    "mws wlan network-5 bind Bridge0",
    "mws wlan network-5 enable",
];

/// A network that somebody else creates under the id while the addition prepares is left
/// alone, and the addition sends nothing.
///
/// The addition reads the networks, checks that nobody changed the router, backs up the
/// startup configuration and checks again before it sends its first line. Whoever creates the
/// network meanwhile makes a conflict, which is raised before the addition sent anything: no
/// network of the addition exists, so none is removed.
#[tokio::test]
async fn a_network_created_by_somebody_else_while_the_add_prepares_is_left_alone() -> TestResult {
    for (when, moment) in [
        ("before the first conflict check", last_change(1)),
        (
            "while the startup configuration is backed up",
            Moment::new("GET", "/ci/startup-config.txt", 1),
        ),
        ("before the second conflict check", last_change(2)),
    ] {
        let fixture = slow_router(FaultInjection::default()).await?;

        let outcome = add_while(&fixture, moment, &FOREIGN).await?;
        let received = lines_received(&fixture);
        let kept = FOREIGN
            .iter()
            .map(|line| holds(&fixture, line))
            .collect::<TestResult<Vec<_>>>()?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(NetworkAddError::NotCreated { source })
                    if matches!(**source, WorkflowError::Conflict { agent: _ })
            ),
            "{when}: {outcome:?}"
        );
        assert_eq!(received, Vec::<String>::new(), "{when}");
        assert_eq!(kept, [true; 4], "{when}");
    }
    Ok(())
}

/// A network that somebody else changed after the addition built it is left alone.
///
/// The enabling is refused as a conflict. The router then lists the id with a name, segment or
/// security the addition did not set: it is not the network the addition built, so the
/// removal is not sent, and the outcome says so.
#[tokio::test]
async fn a_network_somebody_else_changed_after_it_was_built_is_left_alone() -> TestResult {
    for edit in [
        "mws wlan network-5 ssid name foreign-edit",
        "mws wlan network-5 encryption wpa2",
        "mws wlan network-5 bind Bridge1",
    ] {
        let fixture = slow_router(FaultInjection::default()).await?;

        let outcome = add_while(&fixture, last_change(4), &[edit]).await?;
        let received = lines_received(&fixture);
        let kept = holds(&fixture, edit)?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(NetworkAddError::NotOurs { source, may_be_enabled: false })
                    if matches!(**source, WorkflowError::Conflict { agent: _ })
            ),
            "{edit}: {outcome:?}"
        );
        assert_eq!(
            outcome.as_ref().err().and_then(NetworkAddError::left),
            Some(keys::DOMAINS_WIFI_NETWORK_NOT_OURS),
            "{edit}"
        );
        assert!(
            received.iter().all(|line| !line.starts_with("no mws wlan")),
            "{edit}: {received:?}"
        );
        assert!(kept, "{edit}");
    }
    Ok(())
}

/// A change between the two changes that leaves the name, segment and security the addition
/// set alone does not leave the network the addition built behind: it is removed again.
///
/// Somebody else's change of another setting is not what the addition built, so the check
/// that spares a network others changed does not see it: the change of an option the addition
/// did not set (client isolation) is lost with the network, which is the limit of that check.
#[tokio::test]
async fn a_foreign_change_that_spares_what_the_build_set_still_removes_the_built_network()
-> TestResult {
    for (when, line, survives) in [
        (
            "another interface",
            "interface Bridge0 description foreign",
            true,
        ),
        (
            "an option the addition did not set",
            "mws wlan network-5 peer-isolation",
            false,
        ),
    ] {
        let fixture = slow_router(FaultInjection::default()).await?;

        let outcome = add_while(&fixture, last_change(4), &[line]).await?;
        let networks = wifi::networks::read(fixture.context()).await?;
        let kept = holds(&fixture, line)?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(NetworkAddError::Removed { source })
                    if matches!(**source, WorkflowError::Conflict { agent: _ })
            ),
            "{when}: {outcome:?}"
        );
        assert_eq!(networks, Vec::<wifi::Network>::new(), "{when}");
        assert_eq!(kept, survives, "{when}");
    }
    Ok(())
}
