//! Schedules and their timed actions.

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    schedules::{self, ActionTime, ScheduleAction},
};
use kcc_testkit::FaultInjection;

use super::{listed, removals};
use crate::support::{Fixture, PROFILES, TestResult};

/// Todo 36: a schedule is removed by one `no` line naming it with its actions, another
/// schedule stays, and the configuration is read back for the schedule's line.
#[tokio::test]
async fn a_schedule_is_removed_by_its_name_and_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "schedule night",
            "schedule night action start 0 22 1,2,3,4,5",
            "schedule day",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let mut changes = fixture.changes().await?;

        let plan = schedules::plan_remove(fixture.context(), "night").await?;
        drop(changes.apply_cli(schedules::change_request(&plan)?).await?);

        assert_eq!(removals(&fixture), ["no schedule night"], "{firmware:?}");
        let running = fixture.handle().running_config_text();
        assert!(!listed(&running, "schedule night"), "{running}");
        assert!(listed(&running, "schedule day"), "{running}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36: a schedule the router does not list is refused before anything is sent, and one
/// a client still names is refused as in use.
#[tokio::test]
async fn an_absent_schedule_and_one_in_use_are_refused() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(fixture.handle().configure("schedule night"));
        assert!(fixture.handle().configure("schedule day"));
        assert!(
            fixture
                .handle()
                .configure("ip hotspot host 02:00:00:00:36:01 schedule night"),
        );

        let absent = schedules::plan_remove(fixture.context(), "week").await;
        let used = schedules::plan_remove(fixture.context(), "night").await;
        let free = schedules::plan_remove(fixture.context(), "day").await;

        assert!(matches!(absent, Err(DomainError::ItemAbsent)), "{absent:?}");
        assert!(matches!(used, Err(DomainError::ScheduleInUse)), "{used:?}");
        assert!(free.is_ok(), "{free:?}");
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36: a schedule the router keeps after the removal fails it.
#[tokio::test]
async fn a_schedule_the_router_keeps_fails_its_removal() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        assert!(fixture.handle().configure("schedule night"));
        let mut changes = fixture.changes().await?;
        let plan = schedules::plan_remove(fixture.context(), "night").await?;

        let outcome = changes.apply_cli(schedules::change_request(&plan)?).await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 36: one action is removed by the line that names its whole row, the others stay, and
/// an action whose days the router writes as a list (a row no number names) is not guessed.
#[tokio::test]
async fn one_action_is_removed_by_its_whole_row() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "schedule night",
            "schedule night action start 0 22 1,2,3,4,5",
            "schedule night action stop 30 6 1,2,3,4,5",
            "schedule day",
            "schedule day action stop 0 23 1,2,3",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let mut changes = fixture.changes().await?;
        let held = ActionTime::new(ScheduleAction::Stop, 30, 6, "1,2,3,4,5".parse()?);

        let plan = schedules::plan_remove_action(fixture.context(), "night", &held).await?;
        drop(changes.apply_cli(schedules::change_request(&plan)?).await?);

        assert_eq!(
            removals(&fixture),
            ["no schedule night action stop 30 6 1,2,3,4,5"],
            "{firmware:?}"
        );
        let running = fixture.handle().running_config_text();
        assert!(!listed(&running, "action stop 30 6 1,2,3,4,5"), "{running}");
        assert!(listed(&running, "action start 0 22 1,2,3,4,5"), "{running}");
        let other_days = ActionTime::new(ScheduleAction::Stop, 0, 23, "1,2".parse()?);
        let refused = schedules::plan_remove_action(fixture.context(), "day", &other_days).await;
        assert!(
            matches!(refused, Err(DomainError::ItemAbsent)),
            "{refused:?}"
        );
        let gone = schedules::plan_remove_action(fixture.context(), "night", &held).await;
        assert!(matches!(gone, Err(DomainError::ItemAbsent)), "{gone:?}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
