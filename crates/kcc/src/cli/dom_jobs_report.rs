//! Following a background job to its end and printing its result.

use kcc_app::jobs::{JobEvent, JobProgress, JobStatus};
use kcc_i18n::keys;
use serde_json::json;
use tokio::sync::broadcast::{Receiver, error::RecvError};

use super::{
    context::Ctx,
    exit::{Exit, Failure, Outcome},
};

/// Collects `job`'s output lines until it ends.
// cancel-safe: only receives events.
pub(super) async fn follow(job: &str, mut events: Receiver<JobEvent>) -> (JobStatus, Vec<String>) {
    let mut lines = Vec::new();
    loop {
        match events.recv().await {
            Ok(event) if event.id == job => {
                match event.detail {
                    Some(JobProgress::OutputLine(line)) => lines.push(line),
                    Some(JobProgress::Structured(value)) => lines.push(value.to_string()),
                    Some(_) | None => {}
                }
                if event.status != JobStatus::Running {
                    return (event.status, lines);
                }
            }
            Ok(_) | Err(RecvError::Lagged(_)) => {}
            Err(RecvError::Closed) => return (JobStatus::Interrupted, lines),
        }
    }
}

/// Prints a finished job; a job that did not complete is a router failure.
///
/// # Errors
///
/// Returns output failures, or the router failure of an incomplete job.
pub(super) fn report(ctx: &Ctx, job: &str, (status, lines): (JobStatus, Vec<String>)) -> Outcome {
    let out = ctx.out();
    let completed = status == JobStatus::Completed;
    let mut human = lines.clone();
    if completed {
        human.push(out.tr(keys::CLI_JOB_COMPLETED, &[("name", job)]));
    }
    out.emit(
        &json!({ "job_id": job, "status": status, "lines": lines }),
        &human.join("\n"),
    )?;
    if completed {
        Ok(())
    } else {
        Err(Failure::message(
            Exit::Router,
            keys::CLI_JOB_FAILED,
            &[("name", job)],
        ))
    }
}
