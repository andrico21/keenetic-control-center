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
use kcc_catalog::{Risk, ValidationIssue};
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

/// A policy every service can take: the numbers are failed sign-ins and minutes.
fn policy(threshold: u32) -> TestResult<Policy> {
    Ok(Policy::new(threshold, 30, 2)?)
}

/// Every service's policy is set, read back and reset again.
///
/// The reset is the line `lockout-policy 0`, never the `no` form that switches protection off;
/// the reset of the only policy leaves no line of the service and no neighbour touched.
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
            (Some(5), Some(30), Some(2)),
            "{service:?}"
        );
    }
    for service in Service::ALL {
        let removal = lockout::plan_reset(router, service).await?;
        assert_eq!(removal.risk, Risk::Management, "{service:?}");
        drop(changes.apply_cli(setting::request(&removal)?).await?);
        assert_eq!(
            fixture
                .commands_sent()
                .iter()
                .rfind(|line| line.contains("lockout-policy"))
                .map(String::as_str),
            Some(format!("{} 0", service.words().join(" ")).as_str()),
            "the reset is the manual's `lockout-policy 0`, not the disabling `no` form"
        );
        let rows = lockout::read(router).await?;
        let own = rows
            .iter()
            .find(|row| row.service == service)
            .ok_or("the service is not listed")?;
        assert!(own.configured.is_none(), "{service:?} still configured");
        assert!(
            matches!(
                lockout::plan_reset(router, service).await,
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

/// A reset carries the read-back of the other services' lines.
///
/// A router that dropped the neighbour with the reset fails it.
#[tokio::test]
async fn a_reset_that_takes_a_neighbour_policy_fails() -> TestResult {
    for fixture in on_every_line(&FaultInjection::default()).await? {
        let router = fixture.context();
        assert!(fixture.handle().configure("ip http lockout-policy 6 30 2"));
        assert!(fixture.handle().configure("ip ssh lockout-policy 7 30 2"));
        let plan = lockout::plan_reset(router, Service::Ssh).await?;
        assert_eq!(plan.verify.len(), 2, "own line gone and the http neighbour");
        assert!(fixture.handle().configure("no ip http lockout-policy"));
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
        let removal = lockout::plan_reset(router, Service::Http).await?;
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
        assert!(fixture.handle().configure("ip http lockout-policy 5 30 3"));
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

/// A number outside its service's range is refused before any request.
///
/// The ranges are the CLI manual's (minutes); the numbers at the edge of a range are taken.
#[tokio::test]
async fn a_number_outside_its_service_range_is_refused_unsent() -> TestResult {
    let fixture = on_5_2(FaultInjection::default()).await?;
    let router = fixture.context();
    for service in Service::ALL {
        let ranges = service.bounds();
        let (threshold, duration, window) = (
            *ranges.threshold.start(),
            *ranges.duration.end(),
            *ranges.observation_window.end(),
        );
        let edge = Policy::new(threshold, duration, window)?;
        assert!(
            lockout::plan(router, service, edge).await.is_ok(),
            "{service:?}"
        );
        let sent = fixture.handle().request_log().len();
        for (numbers, field) in [
            ((threshold - 1, duration, window), "threshold"),
            ((*ranges.threshold.end() + 1, duration, window), "threshold"),
            ((threshold, duration + 1, window), "duration"),
            ((threshold, duration, window + 1), "observation-window"),
        ] {
            let refused = Policy::new(numbers.0, numbers.1, numbers.2)?;
            assert!(
                matches!(
                    lockout::plan(router, service, refused).await,
                    Err(DomainError::Validation { issues }) if matches!(
                        issues.as_slice(),
                        [ValidationIssue::InvalidValue { field: named }] if named == field
                    )
                ),
                "{service:?} {numbers:?} {field}"
            );
        }
        assert_eq!(fixture.handle().request_log().len(), sent, "{service:?}");
    }
    fixture.shutdown().await?;
    Ok(())
}

/// The ranges are the manual's, and a 0 is never a number.
///
/// Threshold 4 to 20 (FTP 3, VPN server 2), duration 1 to 60 minutes (VPN server 120),
/// observation window 1 to 10 minutes (VPN server 20).
#[test]
fn the_ranges_are_the_manuals() {
    for service in Service::ALL {
        let ranges = service.bounds();
        let (low, long, wide) = match service {
            Service::Http | Service::Ssh | Service::Telnet => (4, 60, 10),
            Service::Ftp => (3, 60, 10),
            Service::VpnServer => (2, 120, 20),
        };
        assert_eq!(
            (ranges.threshold, ranges.duration, ranges.observation_window),
            (low..=20, 1..=long, 1..=wide),
            "{service:?}"
        );
    }
    assert!(matches!(
        Policy::new(0, 15, 3),
        Err(DomainError::Validation { issues: _ })
    ));
}

/// A configured policy that already is the router's default (5, 15, 3) has nothing to reset.
#[tokio::test]
async fn a_policy_equal_to_the_default_has_nothing_to_reset() -> TestResult {
    let fixture = on_5_2(FaultInjection::default()).await?;
    assert!(fixture.handle().configure("ip http lockout-policy 5 15 3"));
    assert!(matches!(
        lockout::plan_reset(fixture.context(), Service::Http).await,
        Err(DomainError::ItemAbsent)
    ));
    fixture.shutdown().await?;
    Ok(())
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
