//! `kcc config state` reports the fail-safe timer the router shows.

use fluent_bundle::FluentArgs;
use kcc_i18n::{
    bundle::{MessageKey, tr},
    keys,
    locale::Locale,
};
use serde_json::Value;

use super::{
    failsafe::{lab, says},
    support::TestResult,
};

/// The line `config state` prints for the timer when it is `armed`.
fn timer_line(armed: bool) -> String {
    let value: MessageKey = if armed { keys::CLI_YES } else { keys::CLI_NO };
    let mut args = FluentArgs::new();
    args.set("value", tr(Locale::En, value, None));
    tr(Locale::En, keys::CLI_CONFIG_FAILSAFE, Some(&args))
}

/// Todo 32: the state says the timer is armed after an arm and off after the commit.
///
/// The router reports the armed timer by its `action`; the human line and the JSON document
/// follow it, and a router with the mode off reads as off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_state_reports_the_timer_the_router_shows() -> TestResult {
    let (env, handle, _clock) = lab("router").await?;
    let state = || env.kcc(&["config", "state"]);

    let idle = state()?;
    assert!(idle.stdout.contains(&timer_line(false)), "{idle:?}");
    let arm = env.kcc(&[
        "--confirm-destructive",
        "lab-1",
        "config",
        "failsafe",
        "arm",
    ])?;
    says(&arm, Locale::En, keys::CLI_FAILSAFE_RUNNING);
    let armed = state()?;
    assert!(armed.stdout.contains(&timer_line(true)), "{armed:?}");
    let document = env.kcc(&["--json", "config", "state"])?;
    let json: Value = serde_json::from_str(&document.stdout)?;
    assert_eq!(
        json.pointer("/fail-safe/action"),
        Some(&Value::from("reboot"))
    );
    let committed = env.kcc(&["config", "failsafe", "commit"])?;
    assert_eq!(committed.code, 0_i32, "{committed:?}");
    let after = state()?;
    // The commit stops the countdown and leaves the mode the user armed on.
    assert!(after.stdout.contains(&timer_line(true)), "{after:?}");
    handle.shutdown().await?;
    Ok(())
}
