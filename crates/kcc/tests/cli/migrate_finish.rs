//! Resumed migration completion preserves the selected recovery mechanism.

extern crate alloc;

use alloc::sync::Arc;
use core::time::Duration;

use kcc_app::{
    audit::read_entries,
    permissions::{Permission, Role, RolesDocument},
    persist::StateStore,
};
use kcc_testkit::{
    DEFAULT_PASSWORD, FakeRouter, migration,
    model::Profile,
    time::{Clock, MockClock},
};

use super::support::{Env, TestResult, router};

/// Scheduled commit needs `Migrate` and `Save` only: the built-in operator and a custom
/// saver both save and cancel the scheduled reboot under the run's `Migrate`.
// NOT cancel-safe: fixture services and audit writes may outlive cancellation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migration_scheduled_commit_needs_no_destructive() -> TestResult {
    let mut scenario = migration::Fixture::default();
    scenario.mode = Some("extender".to_owned());
    let (address, handle) = FakeRouter::builder(Profile::default())
        .build()?
        .with_migration(scenario)
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let env = Env::new("")?;
    let password = env.write(
        "router.password",
        &['a', 'd', 'm', 'i', 'n'].iter().collect::<String>(),
    )?;
    let routers = router("target", address, &password);
    let mut roles = RolesDocument::default();
    roles.roles.push(Role::new(
        "migration-saver".to_owned(),
        [Permission::Read, Permission::Migrate, Permission::Save],
        vec!["target".to_owned()],
    ));
    StateStore::open(&env.state_dir())?.write(&roles)?;
    for role in ["operator", "migration-saver"] {
        env.write_config(&format!("[cli]\nrole = {role:?}\n{routers}"))?;
        let before = handle.request_log().len();

        let run = env.kcc(&["migrate", "finish", "commit"])?;

        assert_eq!(run.code, 0_i32, "{role}: {run:?}");
        let commands = handle
            .request_log()
            .into_iter()
            .skip(before)
            .filter_map(|record| record.command().map(str::to_owned))
            .collect::<Vec<_>>();
        assert_eq!(
            commands,
            ["system configuration save", "no system reboot"],
            "{role}"
        );
    }
    let entries = read_entries(&env.state_dir())?;
    assert!(
        !entries.iter().any(|entry| entry.action == "cli.refused"),
        "nothing refused: {entries:?}"
    );
    handle.shutdown().await?;
    Ok(())
}

/// A rollback of a run made with `--fail-safe` turns its timer off and reboots the router
/// into the saved configuration, so no fail-safe mode is left on in either mode.
// NOT cancel-safe: the fixture arms recovery and rolls back configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migration_rollback_leaves_no_timer_behind() -> TestResult {
    for (mode, expected) in [
        ("extender", &["system reboot"][..]),
        (
            "router",
            &["no system configuration fail-safe timer", "system reboot"][..],
        ),
    ] {
        let mut scenario = migration::Fixture::default();
        scenario.mode = Some(mode.to_owned());
        let (address, handle) = FakeRouter::builder(Profile::default())
            .build()?
            .with_migration(scenario)
            .serve(([127, 0, 0, 1], 0).into())
            .await?;
        let env = Env::new("")?;
        let password = env.write(
            "router.password",
            &['a', 'd', 'm', 'i', 'n'].iter().collect::<String>(),
        )?;
        env.write_config(&router("target", address, &password))?;
        let arm = env.kcc(&[
            "--confirm-destructive",
            "target",
            "config",
            "failsafe",
            "arm",
        ])?;
        assert_eq!(arm.code, 0_i32, "{arm:?}");
        let changed = env.kcc(&["system", "set-description", "rollback-migration"])?;
        assert_eq!(changed.code, 0_i32, "{changed:?}");
        let before = handle.request_log().len();

        let finished = env.kcc(&[
            "--confirm-destructive",
            "target",
            "migrate",
            "finish",
            "rollback",
        ])?;

        assert_eq!(finished.code, 0_i32, "{mode}: {finished:?}");
        assert!(!handle.running_config_text().contains("rollback-migration"));
        assert!(!handle.recovery_armed(), "{mode}: nothing is left armed");
        let commands = handle
            .request_log()
            .into_iter()
            .skip(before)
            .filter_map(|record| record.command().map(str::to_owned))
            .collect::<Vec<_>>();
        assert_eq!(commands, expected, "{mode}");
        handle.shutdown().await?;
    }
    Ok(())
}

/// Finishing without `--fail-safe` sends no timer line, and names the command for a mode
/// that is still on.
// NOT cancel-safe: the fixture arms recovery and saves configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finish_without_the_flag_names_a_mode_left_on() -> TestResult {
    let (address, handle) = FakeRouter::builder(Profile::default())
        .build()?
        .with_migration(migration::Fixture::default())
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&router("target", address, &password))?;
    let arm = env.kcc(&[
        "--confirm-destructive",
        "target",
        "config",
        "failsafe",
        "arm",
    ])?;
    assert_eq!(arm.code, 0_i32, "{arm:?}");
    let before = handle.request_log().len();

    let finished = env.kcc_as_written(&["migrate", "finish", "commit"])?;

    assert_eq!(finished.code, 0_i32, "{finished:?}");
    assert!(
        finished
            .stderr
            .contains("no system configuration fail-safe timer"),
        "{finished:?}"
    );
    let commands = handle
        .request_log()
        .into_iter()
        .skip(before)
        .filter_map(|record| record.command().map(str::to_owned))
        .collect::<Vec<_>>();
    assert_eq!(commands, ["system configuration save"]);
    handle.shutdown().await?;
    Ok(())
}

/// A kept migration commits in either mode and leaves no timer to discard later work.
// NOT cancel-safe: the fixture applies and saves router configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migration_commit_cancels_the_selected_timer() -> TestResult {
    for mode in ["extender", "router"] {
        let mut scenario = migration::Fixture::default();
        scenario.mode = Some(mode.to_owned());
        let clock = Arc::new(MockClock::new());
        let concrete = Arc::clone(&clock);
        let router_clock: Arc<dyn Clock> = concrete;
        let (address, handle) = FakeRouter::builder(Profile::default())
            .clock(router_clock)
            .build()?
            .with_migration(scenario)
            .serve(([127, 0, 0, 1], 0).into())
            .await?;
        let env = Env::new("")?;
        let password = env.write("router.password", DEFAULT_PASSWORD)?;
        env.write_config(&router("target", address, &password))?;
        let source = env.write(
            "source.txt",
            "! $$$ Model: Keenetic Giga\n! $$$ Version: 5.1.0\ninterface Bridge11\n description migrated-finish\n!\n",
        )?;
        let from = format!("file:{}", source.display());
        let plan = env.path("plan.json");
        let path = plan.to_str().ok_or("non-UTF-8 path")?;
        let planned = env.kcc(&["migrate", "plan", "--from", &from, "--out", path])?;
        assert_eq!(planned.code, 0_i32, "{planned:?}");
        let applied = env.kcc(&["migrate", "apply", "--from", &from, "--plan", path, "--yes"])?;
        assert_eq!(applied.code, 0_i32, "{applied:?}");
        let before = handle.request_log().len();

        let finished = env.kcc(&["migrate", "finish", "commit"])?;

        assert_eq!(finished.code, 0_i32, "{mode}: {finished:?}");
        assert!(handle.startup_config_text().contains("migrated-finish"));
        let commands = handle
            .request_log()
            .into_iter()
            .skip(before)
            .filter_map(|record| record.command().map(str::to_owned))
            .collect::<Vec<_>>();
        let expected = if mode == "router" {
            "system configuration fail-safe commit"
        } else {
            "no system reboot"
        };
        assert!(
            commands.iter().any(|command| command == expected),
            "{mode}: {commands:?}"
        );
        if mode == "extender" {
            assert!(
                commands
                    .iter()
                    .any(|command| command == "system configuration save"),
                "scheduled commit must save before disarming: {commands:?}"
            );
        }
        let changed = env.kcc(&["system", "set-description", "after-migration-commit"])?;
        assert_eq!(changed.code, 0_i32, "{changed:?}");
        clock.advance(Duration::from_secs(901));
        let state = env.kcc(&["config", "state"])?;
        assert_eq!(state.code, 0_i32, "{state:?}");
        assert!(
            handle
                .running_config_text()
                .contains("after-migration-commit"),
            "{mode}: a committed migration must not reboot later"
        );
        handle.shutdown().await?;
    }
    Ok(())
}
