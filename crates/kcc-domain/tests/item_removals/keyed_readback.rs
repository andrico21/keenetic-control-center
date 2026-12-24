//! The read-back of a removal decides by the key of the row removed, and fails closed.
//!
//! Each removal is planned on a router that lists the row and applied on one that ignores it
//! and answers the collection in another shape. That router's configuration text holds no line
//! of the row, so the read of the collection is the only check that can fail.

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    dhcp,
    schedules::{self, ActionTime, ScheduleAction},
};
use kcc_testkit::{FaultInjection, model::Firmware};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The MAC address of the lease of the tests.
const MAC: &str = "02:00:00:00:36:01";

/// The outcome of one removal on a router that ignores it.
type Outcome = Result<(), WorkflowError>;

/// A router that ignores every write and answers `show rc` at `pointer` with `answer`.
async fn ignoring(firmware: Firmware, pointer: &str, answer: &Value) -> TestResult<Fixture> {
    let faults = FaultInjection::default()
        .silent_noop_path("parse")
        .rc_override(pointer, answer.clone());
    Fixture::spawn_with_faults(firmware, faults).await
}

/// Removes the static lease [`MAC`], planned where it is listed, on a router whose `show rc`
/// answers the lease rows with `rows`.
async fn lease_removed(firmware: Firmware, rows: &Value) -> TestResult<Outcome> {
    let lister = Fixture::spawn(firmware).await?;
    assert!(
        lister
            .handle()
            .configure(&format!("ip dhcp host {MAC} 192.0.2.50")),
        "the router lists the lease"
    );
    let plan = dhcp::plan_remove_static_lease(lister.context(), MAC.parse()?).await?;
    lister.shutdown().await?;

    let fixture = ignoring(firmware, "/ip/dhcp/host", rows).await?;
    let mut changes = fixture.changes().await?;
    let outcome = dhcp::apply(&mut changes, fixture.context(), &plan)
        .await
        .map(drop);
    drop(changes);
    fixture.shutdown().await?;
    Ok(outcome)
}

/// Removes the action `stop 30 6 1,2,3,4,5` of the schedule `night`, planned where it is listed, on a
/// router whose `show rc` answers the schedule node with `schedule`.
async fn action_removed(firmware: Firmware, schedule: &Value) -> TestResult<Outcome> {
    let lister = Fixture::spawn(firmware).await?;
    for line in [
        "schedule night",
        "schedule night action stop 30 6 1,2,3,4,5",
    ] {
        assert!(lister.handle().configure(line), "{line}");
    }
    let held = ActionTime::new(ScheduleAction::Stop, 30, 6, "1,2,3,4,5".parse()?);
    let plan = schedules::plan_remove_action(lister.context(), "night", &held).await?;
    lister.shutdown().await?;

    let fixture = ignoring(firmware, "/schedule", schedule).await?;
    let mut changes = fixture.changes().await?;
    let outcome = changes
        .apply_cli(schedules::change_request(&plan)?)
        .await
        .map(drop);
    drop(changes);
    fixture.shutdown().await?;
    Ok(outcome)
}

/// Whether `outcome` is a read-back failure of the resource `field`.
fn failed_on(outcome: &Outcome, field: &str) -> bool {
    matches!(outcome, Err(WorkflowError::VerificationFailed { field: found }) if found == field)
}

/// Todo 36: only a readback that shows the lease gone removes it.
///
/// A router that keeps the lease, or answers its rows as text, under another key, as an object
/// that is not empty or as `null`, has not removed it; one that lists none, or only another
/// lease, has.
#[tokio::test]
async fn a_lease_the_readback_cannot_show_gone_fails_on_its_key() -> TestResult {
    let kept = json!({"mac": MAC, "ip": "192.0.2.50"});
    for firmware in PROFILES {
        for rows in [
            json!([kept]),
            json!([MAC]),
            json!([{"host": MAC, "ip": "192.0.2.50"}]),
            json!({"host": MAC, "ip": "192.0.2.50"}),
            Value::Null,
        ] {
            let outcome = lease_removed(firmware, &rows).await?;
            assert!(
                failed_on(&outcome, "show/rc/ip/dhcp/host"),
                "{firmware:?} {rows}: {outcome:?}"
            );
        }
        for rows in [
            json!([]),
            json!([{"mac": "02:00:00:00:36:09", "ip": "192.0.2.51"}]),
        ] {
            let outcome = lease_removed(firmware, &rows).await?;
            assert!(outcome.is_ok(), "{firmware:?} {rows}: {outcome:?}");
        }
    }
    Ok(())
}

/// Todo 36: a router that keeps the action row, or answers the actions as text, under another
/// key or as `null`, has not removed it; one that shows it gone, or only another action, has.
#[tokio::test]
async fn an_action_the_readback_cannot_show_gone_fails_on_its_key() -> TestResult {
    let kept = json!({"action": "stop", "min": "30", "hour": "6", "dow": "1,2,3,4,5"});
    let other = json!({"action": "start", "min": "0", "hour": "22", "dow": "1,2,3,4,5"});
    for firmware in PROFILES {
        for rows in [
            json!([kept]),
            json!(["stop 30 6 1,2,3,4,5"]),
            json!([{"kind": "stop", "min": "30"}]),
            Value::Null,
        ] {
            let outcome = action_removed(firmware, &json!({"night": {"action": rows}})).await?;
            assert!(
                failed_on(&outcome, "/schedule/night/action"),
                "{firmware:?} {rows}: {outcome:?}"
            );
        }
        for rows in [json!([]), json!([other])] {
            let outcome = action_removed(firmware, &json!({"night": {"action": rows}})).await?;
            assert!(outcome.is_ok(), "{firmware:?} {rows}: {outcome:?}");
        }
    }
    Ok(())
}
