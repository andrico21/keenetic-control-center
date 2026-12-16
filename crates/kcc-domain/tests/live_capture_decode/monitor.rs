//! The packet capture status read against the captured answer.

use kcc_domain::{RouterCtx, monitor::read};
use kcc_testkit::capture::replay::Replay;

use crate::{
    capture::{TestResult, spawn},
    decodes,
};

/// The status read decodes the committed real-shape fixture: one row per interface of the
/// answer, none running, and the router's own rule read is empty because the configuration
/// holds no capture line.
#[tokio::test]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
async fn the_committed_fixture_decodes_the_capture_status() -> TestResult {
    let (router, handle) = spawn(&Replay::committed()?).await?;

    let status = read::status(&router).await?;
    let names: Vec<&str> = status.iter().map(|row| row.interface.as_str()).collect();
    assert_eq!(names, ["Bridge0", "PPPoE0"]);
    assert!(status.iter().all(|row| !row.started));
    assert_eq!(read::rules(&router).await?, Vec::new());
    handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_monitor_status() -> TestResult {
    decodes(async |router: &RouterCtx| read::status(router).await).await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_monitor_rules() -> TestResult {
    decodes(async |router: &RouterCtx| read::rules(router).await).await
}
