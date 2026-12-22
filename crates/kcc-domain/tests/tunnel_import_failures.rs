//! What an import that fails leaves on a router that reports KeeneticOS 5.2, and what it never
//! removes: a connection somebody else made, changed after the import, or that existed before it.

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

use core::time::Duration;
use std::process;

use kcc_app::workflow::WorkflowError;
use kcc_domain::vpn_clients::tunnel::{self, TunnelKind, add::TunnelAddError, spec::TunnelSpec};
use kcc_i18n::keys;
use kcc_testkit::{
    FakeRouter, FakeRouterBuilder, FaultInjection,
    model::{Model, Profile},
};
use secrecy::SecretString;
use tokio::time::timeout;

use crate::{
    support::{Fixture, TestResult},
    tunnel_support::{add, holds, lines_received, listed},
};

/// How long a test waits for the request that lets somebody else act.
const WAIT: Duration = Duration::from_secs(20);

/// The fake as a router that reports 5.2.2, with `faults`.
fn router(faults: FaultInjection) -> FakeRouterBuilder {
    FakeRouter::builder(Profile::latest(Model::Kn1811))
        .firmware("5.2.2", "5.02.C.2.0-1")
        .faults(faults)
}

/// An import of `id` from the planted address, brought up when `enabled`.
fn import(id: &str, enabled: bool) -> TunnelSpec {
    let address = format!("https://profiles.example.test/p/planted-{}", process::id());
    let mut spec = TunnelSpec::new(
        TunnelKind::OpenVpn,
        id.to_owned(),
        SecretString::from(address),
    );
    spec.enabled = enabled;
    spec
}

/// A refused import leaves nothing behind: the one line that makes the interface is the only
/// line sent, so no later line names a connection that is not there.
#[tokio::test]
async fn a_refused_import_leaves_nothing_behind() -> TestResult {
    let faults = FaultInjection::default().fail_parse_matching("import", 1);
    let fixture = Fixture::spawn_builder(router(faults), None).await?;

    let outcome = add(&fixture, &import("OpenVPN0", true)).await?;
    let rows = listed(&fixture).await?;
    let received = lines_received(&fixture);
    fixture.shutdown().await?;

    assert!(
        matches!(&outcome, Err(TunnelAddError::NotCreated { source: _ })),
        "{outcome:?}"
    );
    assert_eq!(
        outcome.err().and_then(|error| error.left()),
        Some(keys::DOMAINS_TUNNEL_NOT_CREATED)
    );
    assert!(rows.is_empty(), "{rows:?}");
    assert_eq!(received.len(), 1, "{received:?}");
    Ok(())
}

/// Whether `outcome` failed because a read-back did not show what the change set.
fn failed_read_back(outcome: Result<(), TunnelAddError>) -> bool {
    outcome
        .err()
        .map(WorkflowError::from)
        .is_some_and(|error| matches!(error, WorkflowError::VerificationFailed { field: _ }))
}

/// A router that answers the import and makes nothing is not reported done.
#[tokio::test]
async fn a_router_that_makes_nothing_is_never_reported_done() -> TestResult {
    let faults = FaultInjection::default().silent_noop_path("parse");
    let fixture = Fixture::spawn_builder(router(faults), None).await?;

    let outcome = add(&fixture, &import("OpenVPN0", false)).await?;
    let rows = listed(&fixture).await?;
    fixture.shutdown().await?;

    assert!(failed_read_back(outcome), "the read-back did not fail");
    assert!(rows.is_empty(), "{rows:?}");
    Ok(())
}

/// A router that leaves the imported connection up is not reported done: an import is read back
/// as down before anything brings it up.
#[tokio::test]
async fn an_import_the_router_leaves_up_is_never_reported_built() -> TestResult {
    let faults = FaultInjection::default()
        .config_answers_text("running-config.txt", "interface OpenVPN0\n    up\n");
    let fixture = Fixture::spawn_builder(router(faults), None).await?;

    let outcome = add(&fixture, &import("OpenVPN0", false)).await?;
    fixture.shutdown().await?;

    assert!(failed_read_back(outcome), "the read-back did not fail");
    Ok(())
}

/// A connection the import made and could not bring up is removed again, since the router lists
/// it still holding what the import left.
#[tokio::test]
async fn an_import_that_cannot_be_brought_up_is_removed_again() -> TestResult {
    let faults = FaultInjection::default().fail_parse_matching("OpenVPN0 up", 1);
    let fixture = Fixture::spawn_builder(router(faults), None).await?;

    let outcome = add(&fixture, &import("OpenVPN0", true)).await?;
    let rows = listed(&fixture).await?;
    fixture.shutdown().await?;

    assert!(
        matches!(&outcome, Err(TunnelAddError::Removed { source: _ })),
        "{outcome:?}"
    );
    assert!(rows.is_empty(), "{rows:?}");
    Ok(())
}

/// An import over a connection that existed before fails: nothing is removed, whichever line
/// failed, and the failure says the connection existed.
#[tokio::test]
async fn an_import_over_an_existing_connection_never_removes_it() -> TestResult {
    for (failing, up, expected) in [
        ("import", false, keys::DOMAINS_TUNNEL_OVERWRITTEN),
        ("OpenVPN0 up", true, keys::DOMAINS_TUNNEL_OVERWRITTEN_UP),
    ] {
        let faults = FaultInjection::default().fail_parse_matching(failing, 1);
        let fixture = Fixture::spawn_builder(router(faults), None).await?;
        assert!(fixture.handle().configure("interface OpenVPN0"));

        let outcome = add(&fixture, &import("OpenVPN0", true)).await?;
        let rows = listed(&fixture).await?;
        let received = lines_received(&fixture);
        fixture.shutdown().await?;

        let error = outcome.err().ok_or("the failed import was reported done")?;
        assert!(
            matches!(&error, TunnelAddError::Overwritten { source: _, may_be_up } if *may_be_up == up),
            "{failing}: {error:?}"
        );
        assert_eq!(error.left(), Some(expected));
        assert_eq!(rows, ["OpenVPN0"], "{failing}");
        assert!(
            received
                .iter()
                .all(|line| !line.starts_with("no interface")),
            "{failing}: {received:?}"
        );
    }
    Ok(())
}

/// A foreign edit of the imported connection between the import and the enabling is never
/// removed with it: the compensation proves the connection still holds what the import left.
///
/// A description is a field the compensation reads back by itself; a security level is not, so
/// only the stamp of the connection tells that edit.
#[tokio::test]
async fn a_foreign_edit_of_an_imported_connection_is_never_removed() -> TestResult {
    for (edit, nth) in ["description host-9", "security-level private"]
        .into_iter()
        .flat_map(|edit| (1..=5).map(move |nth| (edit, nth)))
    {
        let slow = FaultInjection::default().latency(Duration::from_millis(60));
        let fixture = Fixture::spawn_builder(router(slow), None).await?;
        let mut changes = fixture.changes().await?;
        let handle = fixture.handle();
        let seen = handle
            .request_log()
            .iter()
            .filter(|record| record.path() == "/rci/show/last-change")
            .count();
        let meddling = async {
            timeout(
                WAIT,
                handle.wait_for_requests("GET", "/rci/show/last-change", seen + nth),
            )
            .await?;
            assert!(
                handle.configure(&format!("interface OpenVPN0 {edit}")),
                "foreign edit"
            );
            TestResult::Ok(())
        };
        let spec = import("OpenVPN0", true);
        let (outcome, meddled) = tokio::join!(
            tunnel::apply_add(&mut changes, fixture.context(), &spec),
            meddling
        );
        drop(changes);
        meddled?;
        let received = lines_received(&fixture);
        let kept = holds(&fixture, "interface OpenVPN0")?;
        fixture.shutdown().await?;

        assert!(
            received
                .iter()
                .all(|line| !line.starts_with("no interface")),
            "{edit}, request {nth}: {received:?}"
        );
        assert!(
            kept,
            "{edit}, request {nth}: the connection is gone: {outcome:?}"
        );
    }
    Ok(())
}

/// A conflict before an import over an existing connection says it was not changed.
///
/// Somebody else changes the connection before the import is sent: the change is refused before a
/// line goes out, the connection is as it was, and the message says it was not changed, not that
/// nothing was created.
#[tokio::test]
async fn a_conflict_before_an_import_over_an_existing_connection_says_it_was_not_changed()
-> TestResult {
    let slow = FaultInjection::default().latency(Duration::from_millis(60));
    let fixture = Fixture::spawn_builder(router(slow), None).await?;
    assert!(fixture.handle().configure("interface OpenVPN0"));
    let mut changes = fixture.changes().await?;
    let handle = fixture.handle();
    let seen = handle
        .request_log()
        .iter()
        .filter(|record| record.path() == "/rci/show/last-change")
        .count();
    let meddling = async {
        timeout(
            WAIT,
            handle.wait_for_requests("GET", "/rci/show/last-change", seen + 1),
        )
        .await?;
        assert!(
            handle.configure("interface OpenVPN0 description host-9"),
            "foreign edit"
        );
        TestResult::Ok(())
    };
    let spec = import("OpenVPN0", true);
    let (outcome, meddled) = tokio::join!(
        tunnel::apply_add(&mut changes, fixture.context(), &spec),
        meddling
    );
    drop(changes);
    meddled?;
    let rows = listed(&fixture).await?;
    fixture.shutdown().await?;

    let error = outcome
        .map(drop)
        .err()
        .ok_or("the import over a changed connection was reported done")?;
    assert!(
        matches!(&error, TunnelAddError::NotChanged { source: _ }),
        "{error:?}"
    );
    assert_eq!(error.left(), Some(keys::DOMAINS_TUNNEL_NOT_CHANGED));
    assert_eq!(rows, ["OpenVPN0"]);
    Ok(())
}
