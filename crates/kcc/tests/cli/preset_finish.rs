//! Resumed preset finish authorizes cleanup before saving.

use kcc_app::audit::read_entries;
use kcc_i18n::{bundle::tr, keys, locale::Locale};
use kcc_testkit::{DEFAULT_PASSWORD, FakeRouter, FaultInjection, migration, model::Profile};

use super::{
    left_run::left_timer_run,
    support::{Env, TestResult, router},
};

/// Native commit needs Save and Migrate, both held by the built-in operator.
// NOT cancel-safe: the fixture arms recovery and commits configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preset_finish_router_operator_commits() -> TestResult {
    let mut scenario = migration::Fixture::default();
    scenario.mode = Some("router".to_owned());
    let (address, handle) = FakeRouter::builder(Profile::default())
        .build()?
        .with_migration(scenario)
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    let routers = router("lab-1", address, &password);
    env.write_config(&routers)?;
    let arm = env.kcc(&[
        "--confirm-destructive",
        "lab-1",
        "config",
        "failsafe",
        "arm",
    ])?;
    assert_eq!(arm.code, 0_i32, "{arm:?}");
    let changed = env.kcc(&["system", "set-description", "operator-preset"])?;
    assert_eq!(changed.code, 0_i32, "{changed:?}");
    let run = left_timer_run(&env, "lab-1").await?;
    env.write_config(&format!("[cli]\nrole = \"operator\"\n{routers}"))?;

    let finish = env.kcc(&["--yes", "preset", "finish", &run, "save"])?;

    assert_eq!(finish.code, 0_i32, "{finish:?}");
    assert!(handle.startup_config_text().contains("operator-preset"));
    assert!(!handle.recovery_armed(), "native commit disarms recovery");
    assert!(
        handle
            .request_log()
            .iter()
            .any(|record| record.command() == Some("system configuration fail-safe commit"))
    );
    handle.shutdown().await?;
    Ok(())
}

/// Finishing an older run by its id never turns off a timer once a newer run started on the
/// router: only the newest run's record counts.
// NOT cancel-safe: the fixture arms recovery and saves configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preset_finish_of_an_older_run_leaves_the_timer() -> TestResult {
    let (address, handle) = FakeRouter::builder(Profile::default())
        .build()?
        .with_migration(migration::Fixture::default())
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&router("lab-1", address, &password))?;
    let older = left_timer_run(&env, "lab-1").await?;
    let _newer: String = left_timer_run(&env, "lab-1").await?;
    let arm = env.kcc(&[
        "--confirm-destructive",
        "lab-1",
        "config",
        "failsafe",
        "arm",
    ])?;
    assert_eq!(arm.code, 0_i32, "{arm:?}");

    let finish = env.kcc(&["--yes", "preset", "finish", &older, "save"])?;

    assert_eq!(finish.code, 0_i32, "{finish:?}");
    assert!(handle.fail_safe_setting().is_some(), "left on");
    handle.shutdown().await?;
    Ok(())
}

/// A resumed extender run: the operator's rollback is refused before any router request,
/// and the operator's save disarms the scheduled reboot under the run's `Migrate`.
// NOT cancel-safe: fixture writes may apply before cancellation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preset_finish_operator_saves_but_cannot_roll_back() -> TestResult {
    let mut scenario = migration::Fixture::default();
    scenario.mode = Some("extender".to_owned());
    let (address, handle) = FakeRouter::builder(Profile::default())
        .build()?
        .with_migration(scenario)
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    let routers = router("lab-1", address, &password);
    env.write_config(&routers)?;
    let arm = env.kcc(&[
        "--confirm-destructive",
        "lab-1",
        "config",
        "failsafe",
        "arm",
    ])?;
    assert_eq!(arm.code, 0_i32, "{arm:?}");
    let changed = env.kcc(&["system", "set-description", "pending-preset"])?;
    assert_eq!(changed.code, 0_i32, "{changed:?}");
    let run = left_timer_run(&env, "lab-1").await?;
    env.write_config(&format!("[cli]\nrole = \"operator\"\n{routers}"))?;
    let before = handle.request_count();
    let startup = handle.startup_config_text();
    let refused = env.kcc(&["--yes", "preset", "finish", &run, "rollback"])?;
    assert_eq!(refused.code, 10_i32, "{refused:?}");
    let entries = read_entries(&env.state_dir())?;
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.action == "cli.refused" && entry.outcome == "forbidden")
            .count(),
        1
    );
    assert_eq!(
        handle.request_count(),
        before,
        "refusal precedes any request"
    );
    assert_eq!(
        handle.startup_config_text(),
        startup,
        "refusal must not save"
    );
    let saved = env.kcc(&["--yes", "preset", "finish", &run, "save"])?;
    assert_eq!(saved.code, 0_i32, "{saved:?}");
    assert!(handle.startup_config_text().contains("pending-preset"));
    assert!(
        handle
            .request_log()
            .iter()
            .any(|record| record.command() == Some("no system reboot")),
        "the scheduled reboot is cancelled"
    );
    handle.shutdown().await?;
    Ok(())
}

/// A saved extender run reports a failed disarm without claiming the save was refused.
// NOT cancel-safe: fixture writes may apply before cancellation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn preset_finish_disarm_failure_reports_saved_change() -> TestResult {
    let mut scenario = migration::Fixture::default();
    scenario.mode = Some("extender".to_owned());
    let (address, handle) = FakeRouter::builder(Profile::default())
        .faults(FaultInjection::default().fail_parse_matching("no system reboot", 1))
        .build()?
        .with_migration(scenario)
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&router("lab-1", address, &password))?;
    let arm = env.kcc(&[
        "--confirm-destructive",
        "lab-1",
        "config",
        "failsafe",
        "arm",
    ])?;
    assert_eq!(arm.code, 0_i32, "{arm:?}");
    let changed = env.kcc(&["system", "set-description", "saved-preset"])?;
    assert_eq!(changed.code, 0_i32, "{changed:?}");
    let run = left_timer_run(&env, "lab-1").await?;
    let finish = env.kcc(&["--yes", "preset", "finish", &run, "save"])?;
    assert_eq!(finish.code, 6_i32, "{finish:?}");
    assert!(
        handle.startup_config_text().contains("saved-preset"),
        "save reached startup"
    );
    assert!(
        finish
            .stderr
            .contains(&tr(Locale::En, keys::FINISH_SAVED_ARMED, None)),
        "{finish:?}"
    );
    assert!(
        handle
            .request_log()
            .iter()
            .any(|record| record.command() == Some("no system reboot")),
        "cleanup attempted"
    );
    handle.shutdown().await?;
    Ok(())
}
