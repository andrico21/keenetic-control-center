//! Resumed migration completion preserves the selected recovery mechanism.

extern crate alloc;

use alloc::sync::Arc;
use core::{net::SocketAddr, time::Duration};

use kcc_app::{
    audit::read_entries,
    permissions::{Permission, Role, RolesDocument},
    persist::StateStore,
};
use kcc_rci::{OutboundPolicy, RciClient, RciClientOptions, auth::Credentials};
use kcc_testkit::{
    DEFAULT_PASSWORD, FakeRouter, FaultInjection, Handle,
    bracket::Recovery,
    migration,
    model::Profile,
    time::{Clock, MockClock},
};
use secrecy::SecretString;

use super::{
    permission_gates::commands_after,
    support::{Env, TestResult, router},
};

/// Plans a one-line migration onto `target` and applies it, keeping it unfinished; `flags`
/// lead the apply, such as `--fail-safe`. Returns the parser lines the apply sent.
// NOT cancel-safe: the router applies the settings.
fn kept_run(env: &Env, handle: &Handle, flags: &[&str]) -> TestResult<Vec<String>> {
    let source = env.write(
        "source.txt",
        "! $$$ Model: Keenetic Giga\n! $$$ Version: 5.1.0\ninterface Bridge11\n description migrated-finish\n!\n",
    )?;
    let from = format!("file:{}", source.display());
    let plan = env.path("plan.json");
    let path = plan.to_str().ok_or("non-UTF-8 path")?;
    let planned = env.kcc_as_written(&["migrate", "plan", "--from", &from, "--out", path])?;
    assert_eq!(planned.code, 0_i32, "{planned:?}");
    let before = handle.request_log().len();
    let apply = ["migrate", "apply", "--from", &from, "--plan", path, "--yes"];
    let applied = env.kcc_as_written(&[flags, &apply].concat())?;
    assert_eq!(applied.code, 0_i32, "{applied:?}");
    Ok(commands_after(handle, before))
}

/// A router of `scenario` with `faults`, configured as `target`.
// NOT cancel-safe: the fixture owns router tasks once served.
async fn served(scenario: migration::Fixture, faults: FaultInjection) -> TestResult<(Env, Handle)> {
    let (address, handle) = FakeRouter::builder(Profile::default())
        .faults(faults)
        .build()?
        .with_migration(scenario)
        .serve(([127, 0, 0, 1], 0).into())
        .await?;
    let env = Env::new("")?;
    let password = env.write("router.password", DEFAULT_PASSWORD)?;
    env.write_config(&router("target", address, &password))?;
    Ok((env, handle))
}

/// Arms the fail-safe timer the way an operator does.
// NOT cancel-safe: the router arms its timer.
fn operator_arms(env: &Env) -> TestResult {
    let arm = env.kcc_as_written(&[
        "--confirm-destructive",
        "target",
        "config",
        "failsafe",
        "arm",
    ])?;
    assert_eq!(arm.code, 0_i32, "{arm:?}");
    Ok(())
}

/// Turns the fail-safe mode off on the router the way an operator does there, not through
/// kcc.
// NOT cancel-safe: the router disarms its timer.
async fn operator_turns_off(address: SocketAddr) -> TestResult {
    let client = RciClient::connect_with(
        format!("http://{address}").parse()?,
        Credentials::new("admin".to_owned(), SecretString::from(DEFAULT_PASSWORD)),
        RciClientOptions::default().with_outbound(OutboundPolicy::default().with_loopback(true)),
    )
    .await?;
    drop(
        client
            .parse("no system configuration fail-safe timer")
            .await?,
    );
    Ok(())
}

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
        env.write_config(&routers)?;
        drop(kept_run(&env, &handle, &["--fail-safe"])?);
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
/// into the saved configuration, whether or not the finish repeats the flag.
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
        let (env, handle) = served(scenario, FaultInjection::default()).await?;
        drop(kept_run(&env, &handle, &["--fail-safe"])?);
        let before = handle.request_log().len();

        let finished = env.kcc_as_written(&[
            "--confirm-destructive",
            "target",
            "migrate",
            "finish",
            "rollback",
        ])?;

        assert_eq!(finished.code, 0_i32, "{mode}: {finished:?}");
        assert!(!handle.running_config_text().contains("migrated-finish"));
        assert!(!handle.recovery_armed(), "{mode}: nothing is left armed");
        assert_eq!(commands_after(&handle, before), expected, "{mode}");
        handle.shutdown().await?;
    }
    Ok(())
}

/// A run made without the timer arms none, and its finish never turns off a timer the
/// operator set: it says the router is counting down and how to stop it.
// NOT cancel-safe: the fixture arms recovery and saves configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finish_leaves_an_operators_countdown_and_says_so() -> TestResult {
    let (env, handle) = served(migration::Fixture::default(), FaultInjection::default()).await?;
    let sent = kept_run(&env, &handle, &[])?;
    assert!(
        !sent.iter().any(|line| Recovery::is_timer_line(line)),
        "no timer was asked for: {sent:?}"
    );
    operator_arms(&env)?;
    let before = handle.request_log().len();

    let finished = env.kcc(&["migrate", "finish", "commit"])?;

    assert_eq!(finished.code, 0_i32, "{finished:?}");
    assert!(
        finished.stderr.contains("restarts in")
            && finished
                .stderr
                .contains("no system configuration fail-safe timer"),
        "{finished:?}"
    );
    assert_eq!(
        commands_after(&handle, before),
        ["system configuration save"]
    );
    assert!(handle.fail_safe_setting().is_some(), "left on");
    handle.shutdown().await?;
    Ok(())
}

/// The finish commands of `step`, as typed.
const fn finishing(step: &str) -> [&str; 5] {
    ["--confirm-destructive", "target", "migrate", "finish", step]
}

/// An older run's timer record does not outlive a newer run: after that run's countdown ran
/// out, a finish of a later run made without the timer leaves the operator's own timer.
// NOT cancel-safe: the fixture applies, reboots and saves or rolls back configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_runs_finish_never_uses_an_older_runs_record() -> TestResult {
    for step in ["commit", "rollback"] {
        let clock = Arc::new(MockClock::new());
        let concrete = Arc::clone(&clock);
        let router_clock: Arc<dyn Clock> = concrete;
        let (address, handle) = FakeRouter::builder(Profile::default())
            .clock(router_clock)
            .build()?
            .with_migration(migration::Fixture::default())
            .serve(([127, 0, 0, 1], 0).into())
            .await?;
        let env = Env::new("")?;
        let password = env.write("router.password", DEFAULT_PASSWORD)?;
        env.write_config(&router("target", address, &password))?;
        drop(kept_run(&env, &handle, &["--fail-safe"])?);
        clock.advance(Duration::from_secs(901));
        operator_turns_off(address).await?;
        drop(kept_run(&env, &handle, &[])?);
        operator_arms(&env)?;
        let before = handle.request_log().len();

        let finished = env.kcc_as_written(&finishing(step))?;

        assert_eq!(finished.code, 0_i32, "{step}: {finished:?}");
        let sent = commands_after(&handle, before);
        assert!(
            !sent
                .iter()
                .any(|line| line == "no system configuration fail-safe timer"),
            "{step}: {sent:?}"
        );
        assert!(handle.fail_safe_setting().is_some(), "{step}: left on");
        handle.shutdown().await?;
    }
    Ok(())
}

/// A finish that turned the run's timer off ends the run's claim: finishing again never
/// turns off a timer the operator set afterwards.
// NOT cancel-safe: the fixture applies and saves or rolls back configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_finish_leaves_an_operators_timer() -> TestResult {
    for step in ["commit", "rollback"] {
        let (env, handle) =
            served(migration::Fixture::default(), FaultInjection::default()).await?;
        drop(kept_run(&env, &handle, &["--fail-safe"])?);
        let first = env.kcc_as_written(&finishing(step))?;
        assert_eq!(first.code, 0_i32, "{step}: {first:?}");
        assert!(
            handle.fail_safe_setting().is_none(),
            "{step}: run's timer off"
        );
        operator_arms(&env)?;
        let before = handle.request_log().len();

        let second = env.kcc_as_written(&finishing(step))?;

        assert_eq!(second.code, 0_i32, "{step}: {second:?}");
        let sent = commands_after(&handle, before);
        assert!(
            !sent
                .iter()
                .any(|line| line == "no system configuration fail-safe timer"),
            "{step}: {sent:?}"
        );
        assert!(handle.fail_safe_setting().is_some(), "{step}: left on");
        handle.shutdown().await?;
    }
    Ok(())
}

/// A rollback whose restart fails after the run's timer was turned off says both.
// NOT cancel-safe: the fixture arms recovery and rolls back configuration.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_restart_after_the_disarm_says_the_timer_is_off() -> TestResult {
    let faults = FaultInjection::default().fail_parse_matching("system reboot", 1);
    let (env, handle) = served(migration::Fixture::default(), faults).await?;
    drop(kept_run(&env, &handle, &["--fail-safe"])?);

    let finished = env.kcc_as_written(&[
        "--confirm-destructive",
        "target",
        "migrate",
        "finish",
        "rollback",
    ])?;

    assert_ne!(finished.code, 0_i32, "{finished:?}");
    assert!(
        finished.stderr.contains("turned the fail-safe timer off")
            && finished.stderr.contains("unsaved"),
        "{finished:?}"
    );
    assert!(!handle.recovery_armed(), "the run's timer is off");
    assert!(handle.running_config_text().contains("migrated-finish"));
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
