//! Negative read-backs of the removal and detail writes over the router's `show rc` shapes.
//!
//! The router keeps the setting (a static tree under `silent_noop_path("parse")`), so each
//! write must fail verification naming the exact field instead of reporting success.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::workflow::{CliChangeRequest, WorkflowError};
use kcc_domain::{
    RouterCtx, router_users,
    schedules::{self, ActionTime, ScheduleAction},
    services,
    vpn_servers::{self, VpnServerChange, VpnServerService},
};
use kcc_testkit::{FaultInjection, model::Firmware};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult, toggle_service};

/// Applies the write `plan` plans on a router that ignores every write and keeps serving
/// `tree` at `root` of `show rc`; returns the field its verification failed on.
async fn failed_field<F>(firmware: Firmware, root: &str, tree: Value, plan: F) -> TestResult<String>
where
    F: FnOnce(&RouterCtx) -> kcc_domain::Result<CliChangeRequest>,
{
    let faults = FaultInjection::default()
        .silent_noop_path("parse")
        .rc_override(root, tree);
    let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
    let request = plan(fixture.context())?;
    let mut changes = fixture.changes().await?;
    let outcome = changes.apply_cli(request).await;
    drop(changes);
    fixture.shutdown().await?;
    match outcome {
        Err(WorkflowError::VerificationFailed { field }) => Ok(field),
        other => Err(format!("{firmware:?}: expected VerificationFailed, got {other:?}").into()),
    }
}

/// Todo 20: disabling a service the router still lists as `true` fails on that service.
#[tokio::test]
async fn a_service_the_router_keeps_enabled_fails_its_disable() -> TestResult {
    for firmware in PROFILES {
        let name = toggle_service(firmware);
        let field = failed_field(firmware, "/service", json!({ name: true }), |router| {
            services::change_request(&services::plan_service(router, name, false)?)
        })
        .await?;
        assert_eq!(field, format!("/service/{name}"), "{firmware:?}");
    }
    Ok(())
}

/// Todo 20: disabling a VPN server service the router still lists fails on that service.
#[tokio::test]
async fn a_vpn_service_the_router_keeps_enabled_fails_its_disable() -> TestResult {
    for firmware in PROFILES {
        let field = failed_field(
            firmware,
            "/service",
            json!({"sstp-server": true}),
            |router| {
                let change = VpnServerChange::Service {
                    service: VpnServerService::Sstp,
                    enabled: false,
                };
                vpn_servers::change_request(&vpn_servers::plan_change(router, &change)?)
            },
        )
        .await?;
        assert_eq!(field, "/service/sstp-server", "{firmware:?}");
    }
    Ok(())
}

/// Todo 20: deleting an account the router still lists fails on that account.
#[tokio::test]
async fn an_account_the_router_keeps_fails_its_delete() -> TestResult {
    for firmware in PROFILES {
        let field = failed_field(firmware, "/user", json!({"bob": {}}), |router| {
            let own = router_users::protection::OwnLogins::new("admin", None)?;
            router_users::change_request(&router_users::plan_delete(router, "bob", &own)?)
        })
        .await?;
        assert_eq!(field, "/user/bob", "{firmware:?}");
    }
    Ok(())
}

/// Todo 20: removing a tag the router still holds fails on the account's tag list.
#[tokio::test]
async fn a_tag_the_router_keeps_fails_its_removal() -> TestResult {
    for firmware in PROFILES {
        let field = failed_field(
            firmware,
            "/user",
            json!({"bob": {"tag": ["cli"]}}),
            |router| {
                let own = router_users::protection::OwnLogins::new("admin", None)?;
                let plan = router_users::plan_tag(router, "bob", &own, ("cli", false))?;
                router_users::change_request(&plan)
            },
        )
        .await?;
        assert_eq!(field, "/user/bob/tag", "{firmware:?}");
    }
    Ok(())
}

/// Todo 20: creating an account without tags is checked by the account's presence alone.
#[tokio::test]
async fn a_tagless_account_the_router_never_listed_fails_its_create() -> TestResult {
    for firmware in PROFILES {
        let field = failed_field(firmware, "/user", json!({"bobby": {}}), |router| {
            router_users::change_request(&router_users::plan_create(router, "bob", &[])?)
        })
        .await?;
        assert_eq!(field, "/user/bob", "{firmware:?}");
    }
    Ok(())
}

/// Todo 20: a schedule action the router does not list fails on the schedule's action rows.
#[tokio::test]
async fn a_schedule_without_the_new_action_fails_its_action_write() -> TestResult {
    for firmware in PROFILES {
        let field = failed_field(firmware, "/schedule", json!({"night": {}}), |router| {
            let action = ActionTime::new(ScheduleAction::Start, 30, 7, "1".parse()?);
            schedules::change_request(&schedules::plan_action(router, "night", &action)?)
        })
        .await?;
        assert_eq!(field, "/schedule/night/action", "{firmware:?}");
    }
    Ok(())
}

/// Todo 20: a schedule that keeps another description fails on the description.
#[tokio::test]
async fn a_schedule_with_another_description_fails_its_description_write() -> TestResult {
    for firmware in PROFILES {
        let field = failed_field(
            firmware,
            "/schedule",
            json!({"night": {"description": "quieter"}}),
            |router| {
                schedules::change_request(&schedules::plan_description(router, "night", "quiet")?)
            },
        )
        .await?;
        assert_eq!(field, "/schedule/night/description", "{firmware:?}");
    }
    Ok(())
}
