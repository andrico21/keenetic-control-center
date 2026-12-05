//! `kcc-capture` stops the fixed read at the first failure that is not the router refusing
//! one read.
//!
//! A router that rejects the session, answers a server error or drops the connection is not
//! asked for every remaining item: the run signs out once, exits 1 and writes nothing. A
//! read the router refuses is still recorded as skipped. Assertion messages never carry a
//! planted value.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;
use std::fs;

use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
use serde_json::Value;
use tempfile::TempDir;

use super::{
    leaks::{CAPTURE, serve},
    paths::{lines, session_start},
    tests::{TestResult, run_capture},
};

/// Items the router answers before it starts to fail.
const READ_FIRST: usize = 3;

/// How many requests of `log` are `line`.
fn count(log: &[String], line: &str) -> usize {
    log.iter().filter(|entry| entry.as_str() == line).count()
}

/// Runs the capture against a fake router built with `faults`, with `--identifiers-out`, and
/// returns the exit code and the request log; the run must have written nothing.
async fn failing_run(faults: FaultInjection) -> Result<(Option<i32>, Vec<String>), Box<dyn Error>> {
    let (address, handle) = serve(FakeRouter::builder(Profile::default()).faults(faults)).await?;
    let scratch = TempDir::new()?;
    let identifiers = scratch.path().join("identifiers.txt");
    let extra = [
        "--identifiers-out".to_owned(),
        identifiers.display().to_string(),
    ];
    let output = run_capture(address, scratch.path(), &extra).await?;
    let log = lines(&handle.request_log());
    handle.shutdown().await?;
    assert!(!scratch.path().join("out").exists(), "nothing is written");
    assert!(!identifiers.exists(), "no identifiers file");
    Ok((output.status.code(), log))
}

/// A router that answers a server error stops the fixed read: the failed read and one
/// sign-out are the last requests.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_error_stops_the_fixed_read_after_one_sign_out() -> TestResult {
    let ready = session_start().await?.len().saturating_add(READ_FIRST);
    let faults = FaultInjection::default().fail_after_requests(u64::try_from(ready)?);
    let (code, log) = failing_run(faults).await?;
    assert_eq!(code, Some(1_i32), "the run fails");
    assert_eq!(
        log.len(),
        ready.saturating_add(2),
        "the failed read and the sign-out, nothing after: {log:?}"
    );
    assert_eq!(log.last().map(String::as_str), Some("DELETE /auth"));
    Ok(())
}

/// A router that drops every session and then refuses the sign-in gets one failed sign-in
/// and no further request: the failed read is requested once.
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_session_gets_one_failed_sign_in_and_no_later_request() -> TestResult {
    let baseline = session_start().await?;
    let ready = baseline.len().saturating_add(READ_FIRST);
    let faults = FaultInjection::default().session_drop_after_requests(u64::try_from(ready)?);
    let (code, log) = failing_run(faults).await?;
    assert_eq!(code, Some(1_i32), "the run fails");
    assert_eq!(
        count(&log, "POST /auth"),
        count(&baseline, "POST /auth").saturating_add(1),
        "one sign-in after the drop: {log:?}"
    );
    assert_eq!(
        count(&log, "GET /rci/show/interface/stat"),
        1,
        "the failed read is requested once: {log:?}"
    );
    assert_eq!(
        log.last().map(String::as_str),
        Some("POST /auth"),
        "nothing follows the failed sign-in: {log:?}"
    );
    Ok(())
}

/// A connection closed before the answer and a body cut off stop the fixed read at that
/// item: no later item is requested.
#[tokio::test(flavor = "multi_thread")]
async fn a_closed_connection_and_a_cut_body_stop_the_fixed_read() -> TestResult {
    for (case, faults) in [
        (
            "closed",
            FaultInjection::default().close_before_answer("show/ip/dhcp/bindings"),
        ),
        (
            "cut",
            FaultInjection::default().cut_body("show/ip/dhcp/bindings"),
        ),
    ] {
        let (code, log) = failing_run(faults).await?;
        assert_eq!(code, Some(1_i32), "{case}: the run fails");
        assert!(
            log.iter()
                .any(|line| line == "GET /rci/show/ip/dhcp/bindings"),
            "{case}: the read was tried"
        );
        assert!(
            !log.iter().any(|line| line == "GET /rci/show/ip/route"),
            "{case}: a later item was requested: {log:?}"
        );
        assert_eq!(
            log.last().map(String::as_str),
            Some("DELETE /auth"),
            "{case}"
        );
    }
    Ok(())
}

/// A read the router refuses is recorded as skipped and the fixed read goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_fixed_read_is_skipped_and_the_read_goes_on() -> TestResult {
    let faults = FaultInjection::default().show_absent("show/ip/dhcp/bindings");
    let (address, handle) = serve(FakeRouter::builder(Profile::default()).faults(faults)).await?;
    let scratch = TempDir::new()?;
    let output = run_capture(address, scratch.path(), &[]).await?;
    handle.shutdown().await?;
    assert!(output.status.success(), "{output:?}");
    let manifest: Value = serde_json::from_str(&fs::read_to_string(
        scratch
            .path()
            .join("out")
            .join(CAPTURE)
            .join("manifest.json"),
    )?)?;
    let entry = |name: &str| -> Option<&Value> {
        let items = manifest.get("items")?.as_array()?;
        items
            .iter()
            .find(|item| item.get("name").and_then(Value::as_str) == Some(name))
    };
    assert_eq!(
        entry("show-ip-dhcp-bindings")
            .and_then(|found| found.get("skipped"))
            .and_then(Value::as_str),
        Some("not-found"),
        "the refused read is skipped"
    );
    assert!(
        entry("show-ip-route").is_some_and(|found| found.get("file").is_some()),
        "the next item is read"
    );
    Ok(())
}
