//! A key that two rows of the router carry names no single row: the planners refuse with
//! `ItemAmbiguous` and send nothing.

use kcc_domain::{
    DomainError, dhcp,
    schedules::{self, ActionTime, ScheduleAction},
};
use kcc_testkit::FaultInjection;
use serde_json::json;

use super::removals;
use crate::support::{Fixture, PROFILES, TestResult};

/// The MAC address of the tests.
const MAC: &str = "02:00:00:00:36:01";

/// Todo 36: a MAC address listed twice (the second time in another case) is not removed,
/// while a lease listed once beside it is.
#[tokio::test]
async fn a_lease_listed_twice_is_ambiguous_and_nothing_is_sent() -> TestResult {
    for firmware in PROFILES {
        let rows = json!([
            {"mac": MAC, "ip": "192.0.2.50"},
            {"mac": MAC.to_uppercase(), "ip": "192.0.2.51"},
            {"mac": "02:00:00:00:36:02", "ip": "192.0.2.52"},
        ]);
        let faults = FaultInjection::default().rc_override("/ip/dhcp/host", rows);
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;

        let twice = dhcp::plan_remove_static_lease(fixture.context(), MAC.parse()?).await;
        let once =
            dhcp::plan_remove_static_lease(fixture.context(), "02:00:00:00:36:02".parse()?).await;

        assert!(
            matches!(twice, Err(DomainError::ItemAmbiguous)),
            "{firmware:?}: {twice:?}"
        );
        assert!(once.is_ok(), "{firmware:?}: {once:?}");
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36: an action row listed twice is not removed, while the other action of the
/// schedule is.
#[tokio::test]
async fn an_action_row_listed_twice_is_ambiguous_and_nothing_is_sent() -> TestResult {
    for firmware in PROFILES {
        let stop = json!({"action": "stop", "min": "30", "hour": "6", "dow": "1,2,3,4,5"});
        let start = json!({"action": "start", "min": "0", "hour": "22", "dow": "1,2,3,4,5"});
        let schedule = json!({"night": {"action": [stop, stop, start]}});
        let faults = FaultInjection::default().rc_override("/schedule", schedule);
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;

        let twice = schedules::plan_remove_action(
            fixture.context(),
            "night",
            &ActionTime::new(ScheduleAction::Stop, 30, 6, "1,2,3,4,5".parse()?),
        )
        .await;
        let once = schedules::plan_remove_action(
            fixture.context(),
            "night",
            &ActionTime::new(ScheduleAction::Start, 0, 22, "1,2,3,4,5".parse()?),
        )
        .await;

        assert!(
            matches!(twice, Err(DomainError::ItemAmbiguous)),
            "{firmware:?}: {twice:?}"
        );
        assert!(once.is_ok(), "{firmware:?}: {once:?}");
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
        fixture.shutdown().await?;
    }
    Ok(())
}
