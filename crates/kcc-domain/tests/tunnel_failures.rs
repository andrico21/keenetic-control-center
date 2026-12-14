//! A tunnel connection addition that fails leaves no half-made connection: each refused line
//! is followed by the removal of the connection, and what is left says so.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;
#[path = "tunnel_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod tunnel_support;

use kcc_domain::vpn_clients::tunnel::{add::TunnelAddError, spec::TunnelSpec};
use kcc_i18n::keys;
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::{
    support::{Fixture, PROFILES, TestResult},
    tunnel_support::{add, holds, lines_received, listed, pptp},
};

/// The connection every test adds: every optional line of a PPP connection, brought up.
fn complete() -> TunnelSpec {
    let mut spec = pptp("PPTP0");
    spec.description = Some("description-5".to_owned());
    spec.via = Some("Bridge0".to_owned());
    spec.enabled = true;
    spec
}

/// A refusal of any line of the addition leaves no connection on the router.
///
/// Each line is refused in turn. The router runs the rest of a batch, so the connection is
/// half made when the failure arrives: it is removed again, and the error says so.
#[tokio::test]
async fn a_refused_line_of_an_added_connection_leaves_no_connection_behind() -> TestResult {
    for firmware in PROFILES {
        for refused in [
            "interface PPTP0",
            " description",
            " peer",
            " authentication identity",
            " authentication password",
            " connect via",
            "PPTP0 up",
        ] {
            let faults = FaultInjection::default().fail_parse_matching(refused, 1);
            let fixture = Fixture::spawn_with_faults(firmware, faults).await?;

            let outcome = add(&fixture, &complete()).await?;
            let rows = listed(&fixture).await?;
            let residue = holds(&fixture, "interface PPTP0")?;
            let neighbour = holds(&fixture, "interface Bridge0")?;
            let sent = lines_received(&fixture);
            fixture.shutdown().await?;

            assert!(
                matches!(outcome, Err(TunnelAddError::Removed { source: _ })),
                "{firmware:?} {refused}: {outcome:?}"
            );
            assert_eq!(
                outcome.as_ref().err().and_then(TunnelAddError::left),
                Some(keys::DOMAINS_TUNNEL_REMOVED)
            );
            assert!(
                rows.is_empty() && !residue,
                "{firmware:?} {refused}: {rows:?}"
            );
            assert!(neighbour, "{firmware:?} {refused}: the neighbour stays");
            assert!(
                sent.iter().any(|line| line == "no interface PPTP0"),
                "{firmware:?} {refused}: {sent:?}"
            );
        }
    }
    Ok(())
}

/// A removal that fails too leaves the connection, and the error says whether it may be up.
#[tokio::test]
async fn a_connection_that_cannot_be_removed_is_reported_with_its_state() -> TestResult {
    for (refused, may_be_up, left) in [
        (" peer", false, keys::DOMAINS_TUNNEL_NOT_REMOVED),
        ("PPTP0 up", true, keys::DOMAINS_TUNNEL_NOT_REMOVED_UP),
    ] {
        let faults = FaultInjection::default()
            .fail_parse_matching(refused, 1)
            .fail_parse_matching("no interface PPTP0", 1);
        let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;

        let outcome = add(&fixture, &complete()).await?;
        let rows = listed(&fixture).await?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(TunnelAddError::NotRemoved {
                    source: _,
                    removal: _,
                    may_be_up: up,
                }) if *up == may_be_up
            ),
            "{refused}: {outcome:?}"
        );
        assert_eq!(
            outcome.as_ref().err().and_then(TunnelAddError::left),
            Some(left)
        );
        assert_eq!(rows, ["PPTP0"], "{refused}: the connection stays");
    }
    Ok(())
}

/// A connection whose lines all went in but that the read-back does not show is not left up:
/// a router that acknowledges the build and keeps nothing fails the read-back and nothing is
/// brought up.
#[tokio::test]
async fn a_router_that_acknowledges_the_build_and_keeps_nothing_is_not_asked_to_bring_it_up()
-> TestResult {
    let faults = FaultInjection::default().silent_noop_path("parse");
    let fixture = Fixture::spawn_with_faults(Firmware::V5_1, faults).await?;

    let outcome = add(&fixture, &complete()).await?;
    let sent = lines_received(&fixture);
    fixture.shutdown().await?;

    assert!(
        matches!(outcome, Err(TunnelAddError::NotCreated { source: _ })),
        "{outcome:?}"
    );
    assert!(sent.iter().all(|line| !line.ends_with(" up")), "{sent:?}");
    Ok(())
}
