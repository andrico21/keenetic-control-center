//! The router-user changes the `users_bracket` suite runs inside the recovery bracket.

use kcc_app::{
    permissions::Permission,
    workflow::{ChangeSet, WorkflowError},
};
use kcc_domain::{
    ChangeOp, RouterCtx,
    configuration::{
        SafetyMode,
        bracket::guarded,
        recovery::{Failure, Fate},
    },
    router_users,
};
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::support::{Fixture, TestResult, TraceCapture};

/// The account the tests add; the seeded ones are `user-1` and `user-2`.
pub(crate) const NEW: &str = "user-3";

/// The tags the new account gets.
pub(crate) const TAGS: [&str; 2] = ["cli", "http"];

/// The target of the one warning a failed write leaves.
pub(crate) const TARGET: &str = "kcc_app::workflow::write_cause";

/// The outcome of a change inside the bracket.
pub(crate) type Outcome = Result<bool, Failure<WorkflowError>>;

/// A KN-1811 on `firmware` in router mode with `faults` and two accounts in the real
/// `show rc user` shape: an object keyed by login name, each with its password hashes and a
/// `tag` list.
pub(crate) async fn seeded(firmware: Firmware, faults: FaultInjection) -> TestResult<Fixture> {
    let fixture = Fixture::spawn_mode(firmware, "router", faults).await?;
    let hash = "0".repeat(32);
    let lines = [
        "user user-1".to_owned(),
        format!("user user-1 password md5 {hash}"),
        format!("user user-1 password nt {hash}"),
        "user user-1 tag cli".to_owned(),
        "user user-1 tag http".to_owned(),
        "user user-2".to_owned(),
        format!("user user-2 password md5 {hash}"),
        format!("user user-2 password nt {hash}"),
        "user user-2 tag sstp".to_owned(),
    ];
    for line in lines {
        if !fixture.handle().configure(&line) {
            return Err("the fake refused a seed line".into());
        }
    }
    Ok(fixture)
}

/// Runs the user change `operation` inside the recovery bracket, as the Web's actions do.
pub(crate) async fn run(fixture: &Fixture, operation: &ChangeOp) -> TestResult<Outcome> {
    let request = router_users::change_request(operation)?;
    let mut changes = fixture.changes().await?;
    let mode = SafetyMode::for_change(&changes)?;
    let outcome = guarded(
        &mut changes,
        fixture.context(),
        mode,
        Permission::ManageUsers,
        || true,
        async move |set: &mut ChangeSet, _router: &RouterCtx| {
            drop(set.apply_cli(request).await?);
            Ok((true, true))
        },
    )
    .await;
    drop(changes);
    Ok(outcome)
}

/// Adds [`NEW`] with [`TAGS`] inside the recovery bracket.
pub(crate) async fn add(fixture: &Fixture) -> TestResult<Outcome> {
    let operation = router_users::plan_create(fixture.context(), NEW, &TAGS)?;
    run(fixture, &operation).await
}

/// Asserts that a bracketed change was applied and its disarm accepted.
pub(crate) fn applied(outcome: Outcome) {
    assert!(
        matches!(outcome, Ok(true)),
        "the change succeeds: {:?}",
        outcome.err().map(|failure| failure.outcome())
    );
}

/// The WARN lines of the failed-write target.
pub(crate) fn warnings(capture: &TraceCapture) -> TestResult<Vec<String>> {
    Ok(capture
        .text()?
        .lines()
        .filter(|line| line.contains(" WARN ") && line.contains(TARGET))
        .map(str::to_owned)
        .collect())
}

/// A failed add: the bracket's failure, its one warning and everything it logged, at every
/// level and target.
pub(crate) type Failed = (Failure<WorkflowError>, String, String);

/// Runs a failing add on `firmware` under `faults` after checking that the disarm left the
/// timer off, that exactly one warning was logged and that no log line names the account.
pub(crate) async fn failed_add(firmware: Firmware, faults: FaultInjection) -> TestResult<Failed> {
    let capture = TraceCapture::install();
    let fixture = seeded(firmware, faults).await?;
    let failure = add(&fixture)
        .await?
        .err()
        .ok_or("the add succeeded under the fault")?;
    assert_eq!(failure.outcome(), Fate::Settled, "the disarm was accepted");
    assert!(!fixture.handle().recovery_armed(), "the timer is off");
    let warned = warnings(&capture)?;
    assert_eq!(warned.len(), 1, "exactly one warning: {warned:?}");
    let warning = warned.first().ok_or("one warning")?.clone();
    let log = capture.text()?;
    for logged in log.lines() {
        assert!(!logged.contains(NEW), "no account name: {logged}");
    }
    fixture.shutdown().await?;
    Ok((failure, warning, log))
}
