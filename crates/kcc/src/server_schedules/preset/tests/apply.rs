//! A preset that applies: kept unsaved, stopped unsaved, or busy.

extern crate alloc;

use alloc::sync::Arc;

use kcc_app::{audit::ActorKind, schedules::ledger::RunOutcome, workflow::WorkflowError};
use kcc_testkit::FaultInjection;
use tokio::time::timeout;

use super::{Bench, FIRST, ID, SECOND, Setup, WAIT, lines, now};
use crate::server_schedules::{
    lines::LineKind,
    run::{Report, run_once},
    tests::rig::TestResult,
};

/// Todo 14: a ready preset is applied, verified and kept unsaved.
///
/// No timer line is sent and the lines stay in the running configuration only;
/// the run is audited as a success and reported with the preset's name; nothing is saved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ready_preset_is_applied_and_kept_unsaved() -> TestResult {
    let bench = Bench::start(Setup::default()).await?;
    bench.capture_office("dns-secure", &[FIRST, SECOND]).await?;
    bench.schedule(false)?;

    let report = bench.run().await?;

    let Report::Finished(RunOutcome::Succeeded { unsaved, checksum }) = report else {
        return Err(format!("{report:?}").into());
    };
    assert!(unsaved && checksum.is_some(), "{unsaved} {checksum:?}");
    let running = lines(&bench.target.running_config_text())?;
    let startup = lines(&bench.target.startup_config_text())?;
    for line in [FIRST, SECOND] {
        assert!(running.iter().any(|found| found == line), "{running:?}");
        assert!(!startup.iter().any(|found| found == line), "never saved");
    }
    let commands = bench.commands();
    assert!(
        !commands
            .iter()
            .any(|command| command.contains("save") || command.contains("fail-safe")),
        "{commands:?}"
    );
    let entries = bench.run_entries().await?;
    let [entry] = entries.as_slice() else {
        return Err(format!("one schedule.run entry: {entries:?}").into());
    };
    assert_eq!(
        (
            entry.actor.kind,
            entry.actor.id.as_str(),
            entry.outcome.as_str(),
            entry.target.as_deref()
        ),
        (
            ActorKind::System,
            "schedule:0000000000000e01",
            "success",
            Some("preset")
        )
    );
    assert_eq!(
        bench.recorder.lines(),
        vec![(
            ID.to_owned(),
            LineKind::PresetApplied {
                preset: "night".to_owned()
            }
        )]
    );
    assert_eq!(
        bench.recorder.jobs().len(),
        1,
        "the applier's job is claimed"
    );
    Ok(())
}

/// A failed verification leaves the lines unsaved: an unattended run arms no timer and
/// reboots nothing; it holds the router's lease until it ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_verification_stays_unsaved_under_the_lease() -> TestResult {
    let bench = Bench::start(Setup {
        faults: FaultInjection::default().silent_noop_path(SECOND),
        ..Setup::default()
    })
    .await?;
    bench.capture_office("dns-secure", &[FIRST, SECOND]).await?;
    bench.schedule(false)?;
    let mut events = bench.actions.jobs().subscribe();

    let deps = Arc::clone(&bench.deps);
    let running = tokio::spawn(async move { run_once(&deps, ID, now()).await });
    drop(timeout(WAIT, events.recv()).await??);
    let mut stall = bench.target.stall();
    assert!(
        timeout(WAIT, stall.held()).await?,
        "a request of the run is held"
    );
    assert!(
        matches!(bench.reserve(), Err(WorkflowError::RouterBusy { actor: _ })),
        "the run holds the lease"
    );
    drop(stall);
    let report = timeout(WAIT, running).await??;

    assert_eq!(
        report,
        Report::Finished(RunOutcome::Failed {
            code: "preset_stopped_unsaved".to_owned()
        })
    );
    let commands = bench.commands();
    assert!(
        !commands
            .iter()
            .any(|command| command.contains("fail-safe") || command.contains("system reboot")),
        "{commands:?}"
    );
    assert!(
        lines(&bench.target.running_config_text())?
            .iter()
            .any(|line| line == FIRST)
    );
    drop(bench.reserve()?);
    Ok(())
}

/// Todo 14: a leased router makes the run busy before anything is sent.
///
/// A run-now is not tried again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leased_router_is_busy() -> TestResult {
    let bench = Bench::start(Setup::default()).await?;
    bench.capture_office("dns-secure", &[FIRST]).await?;
    bench.schedule(false)?;
    let held = bench.reserve()?;

    let report = bench.run().await?;

    assert_eq!(
        report,
        Report::Finished(RunOutcome::Skipped {
            reason: "router_busy".to_owned()
        })
    );
    assert_eq!(bench.commands(), Vec::<String>::new());
    drop(held);
    Ok(())
}
