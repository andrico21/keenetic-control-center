//! The lockout policies of the login services: set, read back, removed on every firmware line
//! (the set commands are documented since 2.08), with the counters of KeeneticOS 5.2, and refused
//! unsent where the value cannot be taken.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    system::{
        lockout::{self, Policy, Service},
        setting,
    },
};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Model, Profile},
};

use crate::support::{Fixture, PROFILES, TestResult};

/// A KN-1811 reporting firmware 5.2.2, the line that has the counters.
async fn on_5_2(faults: FaultInjection) -> TestResult<Fixture> {
    Fixture::spawn_builder(
        FakeRouter::builder(Profile::latest(Model::Kn1811))
            .firmware("5.2.2", "5.02.C.2.0-0")
            .faults(faults),
        None,
    )
    .await
}

/// A router of every firmware line the fake router seeds, and one that reports 5.2.2, each with
/// `faults`.
async fn on_every_line(faults: &FaultInjection) -> TestResult<Vec<Fixture>> {
    let mut fixtures = Vec::new();
    for firmware in PROFILES {
        fixtures.push(Fixture::spawn_with_faults(firmware, faults.clone()).await?);
    }
    fixtures.push(on_5_2(faults.clone()).await?);
    Ok(fixtures)
}

/// A policy every service can take.
fn policy(threshold: u32) -> TestResult<Policy> {
    Ok(Policy::new(threshold, 600, 300)?)
}

/// Every service's policy is set, read back with its three numbers, and removed again; the
/// removal of the only policy leaves no line of the service and no neighbour touched.
#[tokio::test]
async fn every_policy_is_set_read_and_removed() -> TestResult {
    for fixture in on_every_line(&FaultInjection::default()).await? {
        every_policy_round_trips(fixture).await?;
    }
    Ok(())
}

/// One router's round trip of every service's policy.
async fn every_policy_round_trips(fixture: Fixture) -> TestResult {
    let router = fixture.context();
    let mut changes = fixture.changes().await?;
    for service in Service::ALL {
        let set = lockout::plan(router, service, policy(5)?).await?;
        assert_eq!(set.risk, Risk::Management, "{service:?}");
        assert_eq!(set.permission, Permission::Write, "{service:?}");
        drop(changes.apply_cli(setting::request(&set)?).await?);
        let shown = lockout::read(router)
            .await?
            .into_iter()
            .find(|row| row.service == service)
            .and_then(|row| row.configured)
            .ok_or("the policy is not read back")?;
        assert_eq!(
            (shown.threshold, shown.duration, shown.observation_window),
            (Some(5), Some(600), Some(300)),
            "{service:?}"
        );
    }
    for service in Service::ALL {
        let removal = lockout::plan_remove(router, service).await?;
        assert_eq!(removal.risk, Risk::Management, "{service:?}");
        drop(changes.apply_cli(setting::request(&removal)?).await?);
        let rows = lockout::read(router).await?;
        let own = rows
            .iter()
            .find(|row| row.service == service)
            .ok_or("the service is not listed")?;
        assert!(own.configured.is_none(), "{service:?} still configured");
        assert!(
            matches!(
                lockout::plan_remove(router, service).await,
                Err(DomainError::ItemAbsent)
            ),
            "the planner must refuse with the typed error"
        );
    }
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// A change of one service's policy carries the read-back of the other services' lines, and a
/// router that lost a neighbour meanwhile fails it.
#[tokio::test]
async fn a_neighbour_policy_must_stay() -> TestResult {
    for fixture in on_every_line(&FaultInjection::default()).await? {
        let router = fixture.context();
        assert!(fixture.handle().configure("ip ssh lockout-policy 3 120 60"));
        let plan = lockout::plan(router, Service::Http, policy(5)?).await?;
        assert_eq!(plan.verify.len(), 2, "own line and the ssh neighbour");
        assert!(fixture.handle().configure("no ip ssh lockout-policy"));
        let mut changes = fixture.changes().await?;
        let outcome = changes.apply_cli(setting::request(&plan)?).await;
        drop(changes);
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{outcome:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A router that acknowledges the line and keeps the old policy fails the read-back of a set
/// and of a removal.
#[tokio::test]
async fn a_router_that_keeps_the_old_policy_fails_the_read_back() -> TestResult {
    let faults = FaultInjection::default().silent_noop_path("parse");
    for fixture in on_every_line(&faults).await? {
        let router = fixture.context();
        assert!(
            fixture
                .handle()
                .configure("ip http lockout-policy 3 120 60")
        );
        let set = lockout::plan(router, Service::Http, policy(5)?).await?;
        let removal = lockout::plan_remove(router, Service::Http).await?;
        for plan in [set, removal] {
            let mut changes = fixture.changes().await?;
            let outcome = changes.apply_cli(setting::request(&plan)?).await;
            drop(changes);
            assert!(
                matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                "{outcome:?}"
            );
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A longer line the router kept does not satisfy the read-back of a policy kcc sets with all
/// three numbers.
#[tokio::test]
async fn a_policy_that_differs_in_one_number_is_not_the_one_written() -> TestResult {
    let faults = FaultInjection::default().silent_noop_path("parse");
    for fixture in on_every_line(&faults).await? {
        let router = fixture.context();
        assert!(
            fixture
                .handle()
                .configure("ip http lockout-policy 5 600 301")
        );
        let plan = lockout::plan(router, Service::Http, policy(5)?).await?;
        let mut changes = fixture.changes().await?;
        let outcome = changes.apply_cli(setting::request(&plan)?).await;
        drop(changes);
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{outcome:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A number outside its bound is refused before any request, whatever surface sends it.
#[test]
fn a_number_outside_its_bound_is_refused() {
    for (threshold, duration, window) in [
        (0, 600, 300),
        (lockout::MAX_THRESHOLD + 1, 600, 300),
        (5, 0, 300),
        (5, lockout::MAX_SECONDS + 1, 300),
        (5, 600, 0),
        (5, 600, lockout::MAX_SECONDS + 1),
    ] {
        assert!(
            matches!(
                Policy::new(threshold, duration, window),
                Err(DomainError::Validation { issues: _ })
            ),
            "{threshold} {duration} {window}"
        );
    }
}

/// A service is named by its word in any case and the plan carries the router's own spelling.
#[test]
fn a_service_is_found_by_its_word_in_any_case() {
    for service in Service::ALL {
        assert_eq!(
            Service::from_slug(&service.slug().to_uppercase()),
            Some(service)
        );
    }
    assert_eq!(Service::from_slug("https"), None);
}

/// The counters decode with their captured field names; a service the router answers
/// `not-found` for has none, and the other ones still list.
#[tokio::test]
async fn the_counters_are_read_and_a_missing_read_is_none() -> TestResult {
    let fixture = on_5_2(FaultInjection::default()).await?;
    let rows = lockout::read(fixture.context()).await?;
    assert_eq!(rows.len(), Service::ALL.len());
    for row in rows {
        let wanted = matches!(row.service, Service::Http | Service::Ssh | Service::Telnet);
        assert_eq!(row.stats.is_some(), wanted, "{:?}", row.service);
        if let Some(stats) = row.stats {
            assert_eq!(stats.current_blocked, Some(0));
            assert_eq!(stats.total_blocked_per_hour, Some(0));
        }
    }
    fixture.shutdown().await?;
    Ok(())
}

/// Firmware before 5.2 has the policy commands and no counters: every service lists with its
/// policy and none reports a counter.
#[tokio::test]
async fn firmware_before_5_2_lists_the_policies_without_counters() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let rows = lockout::read(fixture.context()).await?;
        assert_eq!(rows.len(), Service::ALL.len(), "{firmware}");
        assert!(rows.iter().all(|row| row.stats.is_none()), "{firmware}");
        fixture.shutdown().await?;
    }
    Ok(())
}
