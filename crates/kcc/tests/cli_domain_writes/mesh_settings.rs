//! `kcc mesh` settings and log and the automatic-update policy of `kcc components`.

use kcc_app::permissions::Permission;
use serde_json::json;

use super::{lab::Lab, support::TestResult};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_backhaul_is_shut_down_with_yes_and_brought_back_without() -> TestResult {
    let lab = Lab::spawn("").await?;
    let unconfirmed = lab.run(&["mesh", "backhaul", "on"])?;
    assert_eq!(unconfirmed.code, 10_i32, "{unconfirmed:?}");
    assert!(
        !lab.fake.running_config_text().contains("backhaul"),
        "nothing was sent"
    );

    drop(lab.json(&["--yes", "mesh", "backhaul", "on"])?);
    let settings = lab.json(&["mesh", "settings"])?;
    assert_eq!(
        settings.get("backhaul_shutdown"),
        Some(&json!(true)),
        "{settings}"
    );
    assert!(
        lab.fake
            .running_config_text()
            .contains("mws backhaul shutdown")
    );

    drop(lab.json(&["mesh", "backhaul", "off"])?);
    let restored = lab.json(&["mesh", "settings"])?;
    assert_eq!(
        restored.get("backhaul_shutdown"),
        Some(&json!(false)),
        "{restored}"
    );
    assert!(
        !lab.fake
            .running_config_text()
            .contains("mws backhaul shutdown")
    );
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_channel_is_set_and_removed_and_a_missing_one_is_refused() -> TestResult {
    let lab = Lab::spawn("").await?;
    drop(lab.json(&["mesh", "member-channel", "Extender0", "stable"])?);
    let settings = lab.json(&["mesh", "settings"])?;
    assert_eq!(
        settings.pointer("/member_channels/0/channel"),
        Some(&json!("stable")),
        "{settings}"
    );
    let ghost = lab.run(&["mesh", "member-channel", "ghost", "stable"])?;
    assert_ne!(ghost.code, 0_i32, "{ghost:?}");
    assert!(!lab.fake.running_config_text().contains("ghost"));

    drop(lab.json(&["mesh", "remove-member-channel", "Extender0"])?);
    let again = lab.run(&["mesh", "remove-member-channel", "Extender0"])?;
    assert_ne!(again.code, 0_i32, "removing what is not there: {again:?}");
    assert!(!lab.fake.running_config_text().contains("update channel"));
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_automatic_update_policy_is_shown_switched_and_its_values_removed() -> TestResult {
    let lab = Lab::spawn("").await?;
    let policy = lab.json(&["components", "auto-update"])?;
    assert_eq!(policy.get("enabled"), Some(&json!(true)), "{policy}");

    drop(lab.json(&["components", "auto-update", "off"])?);
    drop(lab.json(&["components", "auto-update-channel", "stable"])?);
    drop(lab.json(&["components", "auto-update-schedule", "night"])?);
    let changed = lab.json(&["components", "auto-update"])?;
    assert_eq!(
        changed,
        json!({"enabled": false, "channel": "stable", "schedule": "night"})
    );

    drop(lab.json(&["components", "reset-auto-update-channel"])?);
    drop(lab.json(&["components", "clear-auto-update-schedule"])?);
    drop(lab.json(&["components", "auto-update", "on"])?);
    let reset = lab.json(&["components", "auto-update"])?;
    assert_eq!(
        reset,
        json!({"enabled": true, "channel": null, "schedule": null})
    );
    let unset = lab.run(&["components", "reset-auto-update-channel"])?;
    assert_ne!(unset.code, 0_i32, "{unset:?}");
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_transition_log_is_read_and_its_line_count_is_bounded() -> TestResult {
    let lab = Lab::spawn("").await?;
    let log = lab.json(&["mesh", "log", "--lines", "10"])?;
    assert_eq!(log, json!({"entries": [], "cut": false}), "a quiet router");
    let refused = lab.run(&["mesh", "log", "--lines", "0"])?;
    assert_ne!(refused.code, 0_i32, "{refused:?}");
    lab.shutdown().await
}

/// The update-channel list is a write-class action in the catalog: no read command sends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_update_channel_list_is_not_a_command_and_the_router_is_not_asked() -> TestResult {
    let lab = Lab::spawn("").await?;

    let run = lab.run(&["components", "sandboxes"])?;

    assert_ne!(run.code, 0_i32, "{run:?}");
    assert!(
        lab.fake.request_log().iter().all(|record| record
            .commands()
            .flatten()
            .all(|line| line != "components list-sandboxes")),
        "the router was asked"
    );
    lab.shutdown().await
}

/// A role that may only read, and one that may only write, are refused every write command this
/// unit adds before the router is contacted at all.
///
/// Not even the reads that plan the change, or that a session opens with, are sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_that_cannot_both_read_and_write_is_refused_every_setting_before_the_router_is_contacted()
-> TestResult {
    let commands: [&[&str]; 14] = [
        &["--yes", "mesh", "backhaul", "on"],
        &["mesh", "backhaul", "off"],
        &["--yes", "mesh", "auto-ap-shutdown", "on"],
        &["mesh", "member-channel", "Extender0", "stable"],
        &["mesh", "remove-member-channel", "Extender0"],
        &["components", "auto-update", "off"],
        &["components", "auto-update-channel", "stable"],
        &["components", "auto-update-schedule", "schedule-1"],
        &["components", "reset-auto-update-channel"],
        &["components", "clear-auto-update-schedule"],
        &["--yes", "keendns", "set-access", "app-1", "none"],
        &["--yes", "keendns", "remove-proxy", "app-1"],
        &["--yes", "keendns", "transfer-code"],
        &[
            "dns",
            "filter-assign",
            "--remove",
            "--host",
            "02:00:00:00:25:01",
            "--preset",
            "preset-1",
        ],
    ];
    for role in [Permission::Read, Permission::Write] {
        let lab = Lab::spawn("role = \"holder\"").await?;
        lab.add_role("holder", [role])?;
        for command in commands {
            let run = lab.run(command)?;
            assert_eq!(run.code, 10_i32, "{role:?} {command:?}: {run:?}");
        }
        assert_eq!(
            lab.fake.request_log().len(),
            0,
            "{role:?}: a refused command contacted the router"
        );
        lab.shutdown().await?;
    }
    Ok(())
}
