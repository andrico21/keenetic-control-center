//! The compensation of a failed connection removes only what the build set.
//!
//! Somebody else may configure the station, or change the one the build made, while the
//! connection prepares (the startup configuration is backed up first) or between its two
//! changes. A connection whose own preparation is refused as a conflict sent nothing, and a
//! station that is not the one the build made is left alone.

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

use kcc_app::workflow::WorkflowError;
use kcc_domain::wifi::uplink::add::UplinkAddError;
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::{
    race::{Moment, connect_while, last_change, slow_router},
    support::TestResult,
    uplink_support::{STATION, holds, lines_received},
};

/// The lines of a connection somebody else makes on the station the connection wants.
const FOREIGN: [&str; 2] = [
    "interface WifiMaster0/WifiStation0 ssid foreign-5",
    "interface WifiMaster0/WifiStation0 up",
];

/// A station that somebody else configures while the connection prepares is left alone, and
/// the connection sends nothing.
#[tokio::test]
async fn a_station_configured_by_somebody_else_while_the_connection_prepares_is_left_alone()
-> TestResult {
    for (when, moment) in [
        ("before the first conflict check", last_change(1)),
        (
            "while the startup configuration is backed up",
            Moment::new("GET", "/ci/startup-config.txt", 1),
        ),
        ("before the second conflict check", last_change(2)),
    ] {
        let fixture = slow_router(FaultInjection::default()).await?;

        let outcome = connect_while(&fixture, moment, &FOREIGN).await?;
        let received = lines_received(&fixture);
        let kept = FOREIGN
            .iter()
            .map(|line| holds(&fixture, line))
            .collect::<TestResult<Vec<_>>>()?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(UplinkAddError::NotCreated { source })
                    if matches!(**source, WorkflowError::Conflict { agent: _ })
            ),
            "{when}: {outcome:?}"
        );
        assert_eq!(received, Vec::<String>::new(), "{when}");
        assert_eq!(kept, [true; 2], "{when}");
    }
    Ok(())
}

/// A station that somebody else changed after the build is left alone.
///
/// The enabling is refused as a conflict. The router then lists the station with a name or a
/// description the build did not set, or a password the router keeps as it was changed: it is
/// not the connection the build made, so no removal is sent and the outcome says so.
#[tokio::test]
async fn a_station_somebody_else_changed_after_it_was_built_is_left_alone() -> TestResult {
    for edit in [
        "interface WifiMaster0/WifiStation0 ssid foreign-edit",
        "interface WifiMaster0/WifiStation0 description foreign-edit",
        "interface WifiMaster0/WifiStation0 ip address 192.0.2.9 255.255.255.0",
    ] {
        let fixture = slow_router(FaultInjection::default()).await?;

        let outcome = connect_while(&fixture, last_change(4), &[edit]).await?;
        let received = lines_received(&fixture);
        let kept = holds(&fixture, edit)?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(UplinkAddError::NotOurs { source, may_be_up: false })
                    if matches!(**source, WorkflowError::Conflict { agent: _ })
            ),
            "{edit}: {outcome:?}"
        );
        assert_eq!(
            outcome.as_ref().err().and_then(UplinkAddError::left),
            Some(keys::DOMAINS_UPLINK_NOT_OURS),
            "{edit}"
        );
        assert!(
            received
                .iter()
                .all(|line| !line.starts_with("no interface")),
            "{edit}: {received:?}"
        );
        assert!(kept, "{edit}");
    }
    Ok(())
}

/// A change of another interface between the two changes does not leave the connection the
/// build made behind: the station still holds what the build set, and is cleared again.
#[tokio::test]
async fn a_foreign_change_that_spares_what_the_build_set_still_clears_the_built_station()
-> TestResult {
    let fixture = slow_router(FaultInjection::default()).await?;

    let outcome = connect_while(
        &fixture,
        last_change(4),
        &["interface Bridge0 description foreign"],
    )
    .await?;
    let built = holds(&fixture, &format!("interface {STATION} ssid"))?;
    let kept = holds(&fixture, "interface Bridge0 description foreign")?;
    fixture.shutdown().await?;

    assert!(
        matches!(&outcome, Err(UplinkAddError::Removed { source: _ })),
        "{outcome:?}"
    );
    assert!(!built, "what the build set is gone");
    assert!(kept, "the foreign change is kept");
    Ok(())
}

/// A station that somebody else brought up after a refused build is left alone.
///
/// The build was refused, so kcc never sent the enabling: a station that is up is not the one
/// the build made, and the stamp of its settings (which leaves the up state out) cannot tell.
#[tokio::test]
async fn a_station_somebody_else_brought_up_after_a_refused_build_is_left_alone() -> TestResult {
    let faults = FaultInjection::default().fail_parse_matching(" authentication wpa-psk", 1);
    let fixture = slow_router(faults).await?;
    let up = "interface WifiMaster0/WifiStation0 up";

    let outcome = connect_while(&fixture, last_change(3), &[up]).await?;
    let received = lines_received(&fixture);
    let kept = holds(&fixture, up)?;
    fixture.shutdown().await?;

    assert!(
        matches!(
            &outcome,
            Err(UplinkAddError::NotOurs {
                source: _,
                may_be_up: false
            })
        ),
        "{outcome:?}"
    );
    assert!(
        received
            .iter()
            .all(|line| !line.starts_with("no interface")),
        "{received:?}"
    );
    assert!(kept);
    Ok(())
}
