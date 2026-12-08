//! A Wi-Fi network is enabled only if it still holds what the addition built.
//!
//! The enabling is verified against everything the build set, not against its own line alone.
//! Somebody else may delete the network, or edit it, while the build is read back: the
//! refresh that follows adopts that state, and the enabling line would otherwise re-create a
//! bare enabled group or enable a network that no longer holds what the build set.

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

/// The third POST of a clean addition is the enabling: the read of the networks and the build
/// come first.
const ENABLING_POST: Moment = Moment::new("POST", "/rci/", 3);

/// The running configuration is downloaded for the checks, the build's six read-backs and then
/// the enabling's own: the eighth download of a clean addition is the enabling's first
/// read-back.
const ENABLING_FIRST_READ_BACK: Moment = Moment::new("GET", "/ci/running-config.txt", 8);

/// A network somebody else deleted after the build is never left enabled without its password.
///
/// The enabling line creates a bare group where the network was. The enabling's read-back
/// checks the name, segment, security and password the build set, finds none, and the bare
/// group is removed again; a deletion the enabling's own conflict check sees is a conflict
/// raised before anything was sent.
#[tokio::test]
async fn a_network_somebody_else_deleted_after_it_was_built_is_not_left_enabled() -> TestResult {
    for (when, moment, removed) in [
        (
            "before the refresh that follows the build",
            last_change(3),
            true,
        ),
        ("before the enabling is sent", ENABLING_POST, true),
        (
            "before the enabling's own conflict check",
            last_change(4),
            false,
        ),
    ] {
        let fixture = slow_router(FaultInjection::default()).await?;

        let outcome = add_while(&fixture, moment, &["no mws wlan network-5"]).await?;
        let networks = wifi::networks::read(fixture.context()).await?;
        let residue = holds(&fixture, "mws wlan network-5")?;
        fixture.shutdown().await?;

        if removed {
            assert!(
                matches!(
                    &outcome,
                    Err(NetworkAddError::Removed { source })
                        if matches!(**source, WorkflowError::VerificationFailed { field: _ })
                ),
                "{when}: {outcome:?}"
            );
        } else {
            assert!(
                matches!(
                    &outcome,
                    Err(NetworkAddError::NotCreated { source })
                        if matches!(**source, WorkflowError::Conflict { agent: _ })
                ),
                "{when}: {outcome:?}"
            );
        }
        assert_eq!(networks, Vec::<wifi::Network>::new(), "{when}");
        assert!(!residue, "{when}");
    }
    Ok(())
}

/// A network somebody else edited while the build was read back is not enabled unchecked.
///
/// The refresh after the build's read-backs adopts the edit, so the enabling's conflict check
/// passes and its line is sent. Its read-back finds the foreign name, security or segment where
/// the build set another: the failure is followed by the ownership check, which finds a
/// network the addition did not build, and nothing is removed. The network stays enabled, with
/// the foreign value, and the outcome says it may be enabled.
#[tokio::test]
async fn a_network_somebody_else_edited_while_the_build_was_read_back_is_not_taken_for_ours()
-> TestResult {
    for edit in [
        "mws wlan network-5 ssid name foreign-edit",
        "mws wlan network-5 encryption wpa2",
        "mws wlan network-5 bind Bridge1",
    ] {
        let fixture = slow_router(FaultInjection::default()).await?;

        let outcome = add_while(&fixture, last_change(3), &[edit]).await?;
        let received = lines_received(&fixture);
        let kept = holds(&fixture, edit)?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(NetworkAddError::NotOurs { source, may_be_enabled: true })
                    if matches!(**source, WorkflowError::VerificationFailed { field: _ })
            ),
            "{edit}: {outcome:?}"
        );
        assert_eq!(
            outcome.as_ref().err().and_then(NetworkAddError::left),
            Some(keys::DOMAINS_WIFI_NETWORK_NOT_OURS_ENABLED),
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

/// A network somebody else took the bands from while the build was read back is not enabled
/// unchecked.
///
/// The network still holds the name, segment and security the build set, so it is the
/// addition's: the enabling's read-back misses the band, and the network is removed again.
#[tokio::test]
async fn a_network_that_lost_its_bands_while_the_build_was_read_back_is_not_left_enabled()
-> TestResult {
    let fixture = slow_router(FaultInjection::default()).await?;

    let outcome = add_while(
        &fixture,
        last_change(3),
        &["no mws wlan network-5 band all"],
    )
    .await?;
    let networks = wifi::networks::read(fixture.context()).await?;
    fixture.shutdown().await?;

    assert!(
        matches!(
            &outcome,
            Err(NetworkAddError::Removed { source })
                if matches!(**source, WorkflowError::VerificationFailed { field: _ })
        ),
        "{outcome:?}"
    );
    assert_eq!(networks, Vec::<wifi::Network>::new());
    Ok(())
}

/// An enabling that did not apply is not reported as complete.
///
/// Somebody else disables the network just before the enabling's first read-back: the router
/// acknowledged the `enable` line, yet the read-back finds the network disabled. The network is
/// kcc's still, so it is removed again and the outcome is a failed verification.
#[tokio::test]
async fn an_enabling_that_somebody_else_undid_is_not_reported_as_complete() -> TestResult {
    let fixture = slow_router(FaultInjection::default()).await?;

    let outcome = add_while(
        &fixture,
        ENABLING_FIRST_READ_BACK,
        &["no mws wlan network-5 enable"],
    )
    .await?;
    let networks = wifi::networks::read(fixture.context()).await?;
    fixture.shutdown().await?;

    assert!(
        matches!(
            &outcome,
            Err(NetworkAddError::Removed { source })
                if matches!(**source, WorkflowError::VerificationFailed { field: _ })
        ),
        "{outcome:?}"
    );
    assert_eq!(networks, Vec::<wifi::Network>::new());
    Ok(())
}

/// A network somebody else re-created without a password is never left enabled without one.
///
/// The refresh after the build's read-backs adopts the new network, which holds the name,
/// segment and security the build set, and the enabling's line is sent for it. Its read-back
/// requires the password to be stored, finds none, and the network, which still holds what the
/// addition set, is removed again.
#[tokio::test]
async fn a_network_somebody_else_re_created_without_a_password_is_not_left_enabled() -> TestResult {
    let fixture = slow_router(FaultInjection::default()).await?;

    let outcome = add_while(
        &fixture,
        last_change(3),
        &[
            "no mws wlan network-5",
            "mws wlan network-5",
            "mws wlan network-5 ssid name ssid-5",
            "mws wlan network-5 encryption wpa3",
            "mws wlan network-5 bind Bridge0",
            "mws wlan network-5 band all",
        ],
    )
    .await?;
    let networks = wifi::networks::read(fixture.context()).await?;
    fixture.shutdown().await?;

    assert!(
        matches!(
            &outcome,
            Err(NetworkAddError::Removed { source })
                if matches!(**source, WorkflowError::VerificationFailed { field: _ })
        ),
        "{outcome:?}"
    );
    assert_eq!(networks, Vec::<wifi::Network>::new());
    Ok(())
}
