//! The compensation of a failed tunnel connection addition reports what it did.
//!
//! A router may take a connection beside the one being removed while the removal is on its
//! way: the removal's read-back of the neighbour fails though the connection itself is gone.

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

use kcc_domain::vpn_clients::tunnel::add::TunnelAddError;
use kcc_testkit::FaultInjection;

use crate::{
    race::{Moment, add_while, last_change, slow_router},
    support::TestResult,
    tunnel_support::{holds, lines_received},
};

/// A connection that is gone is reported as removed, though a neighbour that somebody else took
/// while the removal was on its way fails the removal's read-back.
///
/// A refused line makes the addition undo itself; the neighbour goes when the removal has been
/// sent and before its read-back downloads the configuration.
#[tokio::test]
async fn a_removed_connection_is_reported_removed_when_a_neighbour_goes_meanwhile() -> TestResult {
    let faults = FaultInjection::default().fail_parse_matching("authentication identity", 1);
    let fixture = slow_router(faults).await?;
    assert!(fixture.handle().configure("interface PPTP1"));

    let outcome = add_while(
        &fixture,
        Moment::new("GET", "/ci/running-config.txt", 5),
        &["no interface PPTP1"],
    )
    .await?;
    let received = lines_received(&fixture);
    let built = holds(&fixture, "interface PPTP0")?;
    let neighbour = holds(&fixture, "interface PPTP1")?;
    fixture.shutdown().await?;

    assert!(
        received.iter().any(|line| line == "no interface PPTP0"),
        "{received:?}"
    );
    assert!(!built && !neighbour, "{received:?}");
    assert!(
        matches!(&outcome, Err(TunnelAddError::Removed { source: _ })),
        "{outcome:?}"
    );
    Ok(())
}

/// A failed enabling that did bring the connection up is still removed: the stamp that proves
/// the connection is ours leaves out the `up` line, which the enabling itself changed.
///
/// A neighbour somebody else had taken goes while the enabling is on its way, so its read-back
/// of the neighbours fails after `up` was applied.
#[tokio::test]
async fn a_connection_the_failed_enabling_brought_up_is_still_removed() -> TestResult {
    let fixture = slow_router(FaultInjection::default()).await?;
    assert!(fixture.handle().configure("interface PPTP9"));

    let outcome = add_while(&fixture, last_change(3), &["no interface PPTP9"]).await?;
    let received = lines_received(&fixture);
    let built = holds(&fixture, "interface PPTP0")?;
    fixture.shutdown().await?;

    assert!(
        received.iter().any(|line| line == "no interface PPTP0"),
        "{received:?}"
    );
    assert!(!built, "{received:?}");
    assert!(
        matches!(&outcome, Err(TunnelAddError::Removed { source: _ })),
        "{outcome:?}"
    );
    Ok(())
}
