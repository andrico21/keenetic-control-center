//! The compensation of a failed tunnel connection addition removes only a connection that holds
//! what the addition set.
//!
//! Somebody else may create a connection of the same name, or change the one the addition built,
//! while the addition prepares (the startup configuration is backed up first) or between its two
//! changes. An addition whose own preparation is refused as a conflict sent nothing, and a
//! connection that is not the one the addition built is left alone.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "tunnel_support/race.rs"]
mod race;
mod support;
#[path = "tunnel_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod tunnel_support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::vpn_clients::tunnel::add::TunnelAddError;
use kcc_i18n::keys;
use kcc_testkit::FaultInjection;

use crate::{
    race::{Moment, add_while, last_change, slow_router},
    support::TestResult,
    tunnel_support::{holds, lines_received},
};

/// The lines of a connection somebody else creates under the name the addition wants.
const FOREIGN: [&str; 3] = [
    "interface PPTP0",
    "interface PPTP0 authentication identity foreign-5",
    "interface PPTP0 up",
];

/// A connection that somebody else creates under the name while the addition prepares is left
/// alone, and the addition sends nothing.
///
/// Whoever creates the connection meanwhile makes a conflict, which is raised before the
/// addition sent anything: no connection of the addition exists, so none is removed.
#[tokio::test]
async fn a_connection_created_by_somebody_else_while_the_add_prepares_is_left_alone() -> TestResult
{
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
                Err(TunnelAddError::NotCreated { source })
                    if matches!(**source, WorkflowError::Conflict { agent: _ })
            ),
            "{when}: {outcome:?}"
        );
        assert_eq!(received, Vec::<String>::new(), "{when}");
        assert_eq!(kept, [true; 3], "{when}");
    }
    Ok(())
}

/// A connection that somebody else changed after the addition built it is left alone.
///
/// The enabling is refused as a conflict. The router then lists the name with a login or a
/// description the addition did not set: it is not the connection the addition built, so the
/// removal is not sent, and the outcome says so.
#[tokio::test]
async fn a_connection_somebody_else_changed_after_it_was_built_is_left_alone() -> TestResult {
    for edit in [
        "interface PPTP0 authentication identity foreign-edit",
        "interface PPTP0 description foreign-edit",
    ] {
        let fixture = slow_router(FaultInjection::default()).await?;

        let outcome = add_while(&fixture, last_change(4), &[edit]).await?;
        let received = lines_received(&fixture);
        let kept = holds(&fixture, edit)?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(TunnelAddError::NotOurs { source, may_be_up: false })
                    if matches!(**source, WorkflowError::Conflict { agent: _ })
            ),
            "{edit}: {outcome:?}"
        );
        assert_eq!(
            outcome.as_ref().err().and_then(TunnelAddError::left),
            Some(keys::DOMAINS_TUNNEL_NOT_OURS),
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
/// addition built behind: it still holds what the build set, and is removed again.
#[tokio::test]
async fn a_foreign_change_that_spares_what_the_build_set_still_removes_the_built_connection()
-> TestResult {
    let fixture = slow_router(FaultInjection::default()).await?;

    let outcome = add_while(
        &fixture,
        last_change(4),
        &["interface Bridge0 description foreign"],
    )
    .await?;
    let built = holds(&fixture, "interface PPTP0")?;
    let kept = holds(&fixture, "interface Bridge0 description foreign")?;
    fixture.shutdown().await?;

    assert!(
        matches!(&outcome, Err(TunnelAddError::Removed { source: _ })),
        "{outcome:?}"
    );
    assert!(!built, "the connection the addition built is gone");
    assert!(kept, "the foreign change is kept");
    Ok(())
}
