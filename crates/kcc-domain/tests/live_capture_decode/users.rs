//! The reads a router-user change makes before it sends anything: the accounts (`reads.rs`)
//! and the fail-safe timer's state its recovery bracket starts from.

use kcc_app::workflow::{LastChange, fail_safe};
use kcc_domain::configuration::{LastChangeState, SafetyMode};
use kcc_testkit::capture::replay::Replay;

use crate::capture::{self, TestResult};

/// Todo 32: kcc tells the captured fail-safe timer's state.
///
/// The captured `show last-change` decodes into a timer state kcc can tell armed from off,
/// so a router-user change's bracket can arm, read the arm back, and disarm on this router,
/// even when it reports no system mode.
#[test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
fn live_system_fail_safe_state() -> TestResult {
    let Some(directory) = capture::directory()? else {
        return Ok(());
    };
    let captured = Replay::load(&directory)?;
    let answer = captured
        .json("show-last-change")
        .ok_or("the capture has no show-last-change item")?;
    let state: LastChangeState = serde_json::from_value(answer.clone())?;
    let timer = state
        .fail_safe
        .ok_or("show last-change has no fail-safe object")?;
    let object = answer.get("fail-safe").cloned().unwrap_or_default();
    if fail_safe::armed(&object) != Some(timer.armed()) {
        return Err("the timer's state is not readable from the captured answer".into());
    }
    let baseline = LastChange::new(String::new(), String::new(), String::new(), false, object);
    if SafetyMode::decide(None, &baseline) != Ok(SafetyMode::Router) {
        return Err("the captured timer does not select the fail-safe timer".into());
    }
    Ok(())
}
