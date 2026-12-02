//! The DNS rebind protection over the shape of the router's own tree.
//!
//! The 5.1 catalog's `dns-proxy rebind-protect` has no argument: `auto` and `strict` are
//! keywords of its synopsis and `no` switches it off. `show rc dns-proxy` of a real KN-1811
//! on 5.1.10 keeps the setting as `rebind-protect` with the keyword set as `true`.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::workflow::WorkflowError;
use kcc_catalog::ValidatedRequest;
use kcc_domain::dns::{self, DnsChange, RebindProtection};
use kcc_testkit::{FaultInjection, model::Firmware};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The `rebind-protect` member of `show rc dns-proxy` on `fixture`.
async fn member(fixture: &Fixture) -> TestResult<Option<Value>> {
    let configuration = dns::read_configuration(fixture.context()).await?;
    Ok(configuration
        .dns_proxy
        .and_then(|proxy| proxy.get("rebind-protect").cloned()))
}

/// Sets `mode` through the planner and the change workflow.
async fn set(fixture: &Fixture, mode: RebindProtection) -> TestResult {
    let plan = dns::plan_change(fixture.context(), &DnsChange::RebindProtect(mode))?;
    let request = dns::change_request(&plan)?;
    let mut changes = fixture.changes().await?;
    drop(changes.apply_cli(request).await?);
    drop(changes);
    Ok(())
}

/// Todo 34: the rebind protection is set to `auto`, `strict` and off, each read back.
///
/// Only what the catalog allows is sent: the keyword, or `no` alone. The read-back is the
/// member of `show rc dns-proxy` the router keeps (`auto` as `true`), and off is no member.
#[tokio::test]
async fn the_rebind_protection_is_set_in_every_direction_and_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let sets = [
            (
                RebindProtection::Auto,
                "dns-proxy rebind-protect auto",
                Some(json!({"auto": true})),
            ),
            (
                RebindProtection::Strict,
                "dns-proxy rebind-protect strict",
                Some(json!({"strict": true})),
            ),
            (RebindProtection::Off, "", None),
        ];
        for (mode, line, expected) in sets {
            set(&fixture, mode).await?;

            let running = fixture.handle().running_config_text();
            assert_eq!(
                member(&fixture).await?,
                expected,
                "{firmware:?} {mode:?}: {running}"
            );
            assert_eq!(
                running.contains("rebind-protect"),
                !line.is_empty(),
                "{firmware:?} {mode:?}: {running}"
            );
            assert!(running.contains(line), "{firmware:?} {mode:?}: {running}");
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 34: a router that keeps another member fails the read-back on that member.
///
/// It ignores every write and keeps `auto`: asking for `strict` names the member the
/// router lacks, and asking for `auto` off fails on the member that is still there. No
/// success is reported for a change the router did not make.
#[tokio::test]
async fn a_router_that_keeps_the_old_mode_fails_the_read_back() -> TestResult {
    for firmware in PROFILES {
        for (mode, field) in [
            (RebindProtection::Strict, "/rebind-protect/strict"),
            (RebindProtection::Off, "dns-proxy rebind-protect"),
        ] {
            let faults = FaultInjection::default()
                .silent_noop_path("parse")
                .rc_override("/dns-proxy", json!({"rebind-protect": {"auto": true}}));
            let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
            assert!(fixture.handle().configure("dns-proxy rebind-protect auto"));
            let plan = dns::plan_change(fixture.context(), &DnsChange::RebindProtect(mode))?;
            let request = dns::change_request(&plan)?;
            let mut changes = fixture.changes().await?;

            let outcome = changes.apply_cli(request).await.map(drop);

            drop(changes);
            fixture.shutdown().await?;
            assert!(
                matches!(&outcome, Err(WorkflowError::VerificationFailed { field: found }) if found == field),
                "{firmware:?} {mode:?}: {outcome:?}"
            );
        }
    }
    Ok(())
}

/// Todo 34: the request the catalog validated carries no argument.
#[tokio::test]
async fn the_validated_request_carries_no_mode_argument() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let bodies = [
        (RebindProtection::Auto, json!({})),
        (RebindProtection::Strict, json!({})),
        (RebindProtection::Off, json!({"no": true})),
    ];
    for (mode, body) in bodies {
        let plan = dns::plan_change(fixture.context(), &DnsChange::RebindProtect(mode))?;

        let sent: Vec<&Value> = plan.requests.iter().map(ValidatedRequest::value).collect();

        assert_eq!(sent, [&body], "{mode:?}");
    }
    fixture.shutdown().await?;
    Ok(())
}
