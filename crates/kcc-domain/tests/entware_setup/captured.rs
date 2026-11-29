//! The setup watcher on installer records in the shape KN-1811 5.1.10 writes: a syslog
//! `timestamp` member, the process in `ident`, no bracket prefix.

use kcc_app::jobs::JobStatus;
use kcc_domain::{entware::setup::SetupFailure, logging};
use kcc_testkit::{FaultInjection, entware_install::InstallFault};
use serde_json::Value;

use super::{Lab, on_drive, ready};
use crate::support::{TestResult, administrator};

/// Runs the fixture-drive setup under `fault` and returns the job's final status and
/// message, and the router log's installer records as the fake served them.
async fn installed(
    fault: Option<InstallFault>,
) -> TestResult<(JobStatus, Option<String>, Vec<Value>)> {
    let faults = fault.map_or_else(FaultInjection::default, |found| {
        FaultInjection::default().entware_install(found)
    });
    let lab = Lab::spawn(ready(faults)).await?;
    let role = administrator();
    let changes = lab.fixture.changes_as(&role).await?;
    let id = lab.start_with(&role, changes, on_drive()).await?;
    let record = lab.finished(&id).await?;
    let text = logging::read_log(lab.fixture.context(), 500).await?;
    let answer: Value = serde_json::from_str(&text)?;
    let installer = answer
        .get("log")
        .and_then(Value::as_object)
        .ok_or("no log records")?
        .values()
        .filter(|entry| {
            entry
                .pointer("/message/message")
                .and_then(Value::as_str)
                .is_some_and(|message| message.starts_with("Opkg::Manager: "))
        })
        .cloned()
        .collect();
    Ok((record.status, record.message, installer))
}

/// Whether `entry` has the captured record shape: `id`, `ident`, a 3-part syslog
/// `timestamp`, `message` with `label`, `level` and text without a bracket prefix.
fn captured_shape(entry: &Value) -> bool {
    let text = |pointer: &str| entry.pointer(pointer).and_then(Value::as_str);
    let stamp = text("/timestamp").map(|stamp| stamp.split_ascii_whitespace().count());
    entry.get("id").is_some_and(Value::is_u64)
        && text("/ident").is_some_and(|ident| !ident.is_empty())
        && stamp == Some(3)
        && entry.get("time").is_none()
        && text("/message/label").is_some()
        && text("/message/level").is_some()
        && text("/message/message").is_some_and(|message| !message.starts_with('['))
}

/// Todo 21: the installer writes captured-shape records, and the watcher completes the
/// setup on its success line.
#[tokio::test(start_paused = true)]
async fn captured_installer_records_complete_the_setup() -> TestResult {
    let (status, message, records) = installed(None).await?;

    assert_eq!(status, JobStatus::Completed, "{message:?}");
    assert_eq!(records.len(), 5, "{records:?}");
    assert!(records.iter().all(captured_shape), "{records:?}");
    Ok(())
}

/// Todo 21: a captured-shape installer error fails the job naming the installer step it
/// followed, and `Exec format error` fails it as the wrong architecture, never as a
/// missing success line.
#[tokio::test(start_paused = true)]
async fn captured_installer_errors_fail_the_job_as_installer_errors() -> TestResult {
    for (fault, failure, written) in [
        (
            InstallFault::ErrorRecord,
            SetupFailure::InstallerError { installer_step: 2 },
            3,
        ),
        (
            InstallFault::ExecFormatError,
            SetupFailure::WrongArchitecture,
            2,
        ),
    ] {
        let (status, message, records) = installed(Some(fault)).await?;

        assert_eq!(status, JobStatus::Failed, "{fault:?}");
        assert_eq!(message, Some(failure.to_string()), "{fault:?}");
        assert_eq!(records.len(), written, "{fault:?}: {records:?}");
        assert!(records.iter().all(captured_shape), "{fault:?}: {records:?}");
        let last = records.last().ok_or("no installer record")?;
        assert_eq!(
            last.pointer("/message/level").and_then(Value::as_str),
            Some("Error"),
            "{fault:?}"
        );
    }
    Ok(())
}
