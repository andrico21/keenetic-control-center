//! Wi-Fi network and radio option commands: `kcc wifi network ...`, `radio-option` and
//! `radio-standard`.

use std::process;

use serde_json::Value;

use super::{lab::Lab, support::TestResult};

/// A marker that no output or audit entry carries unless it was planted.
fn marker(kind: &str) -> String {
    format!("planted-{kind}-{}", process::id())
}

/// Gives the router two networks, the first holding an 802.11r key and a password.
fn seed(lab: &Lab, key: &str, password: &str) {
    for line in [
        "mws wlan network-1",
        "mws wlan network-1 ssid name ssid-1",
        "mws wlan network-1 bind Bridge0",
        "mws wlan network-1 enable",
        &format!("mws wlan network-1 wpa psk {password}"),
        &format!("mws wlan network-1 ft iapp key {key}"),
        "mws wlan network-2",
        "mws wlan network-2 ssid name ssid-2",
        "mws wlan network-2 bind Bridge1",
    ] {
        assert!(lab.fake.configure(line), "{line}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn network_options_are_listed_switched_and_refused_for_an_unlisted_network() -> TestResult {
    let (key, password) = (marker("key"), marker("password"));
    let lab = Lab::spawn("").await?;
    seed(&lab, &key, &password);

    let listed = lab.json(&["wifi", "network", "list"])?;
    let shown = listed.to_string();
    assert!(
        !shown.contains(&key) && !shown.contains(&password),
        "{shown}"
    );
    assert_eq!(listed.as_array().map(Vec::len), Some(2), "{listed}");
    let applied = lab.json(&[
        "wifi",
        "network",
        "option",
        "network-1",
        "client-isolation",
        "on",
    ])?;
    assert_eq!(
        applied.get("applied"),
        Some(&Value::Bool(true)),
        "{applied}"
    );
    assert!(lab.fake.running_config_text().contains("peer-isolation"));
    drop(lab.json(&[
        "wifi",
        "network",
        "option",
        "network-1",
        "client-isolation",
        "off",
    ])?);
    assert!(!lab.fake.running_config_text().contains("peer-isolation"));
    let before = lab.fake.running_config_text();
    let refused = lab.run(&[
        "wifi",
        "network",
        "option",
        "network-9",
        "protected-setup",
        "on",
    ])?;
    assert_eq!(refused.code, 4_i32, "{refused:?}");
    assert_eq!(lab.fake.running_config_text(), before, "nothing was sent");
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_mobility_domain_is_set_checked_and_cleared() -> TestResult {
    let lab = Lab::spawn("").await?;
    seed(&lab, &marker("key"), &marker("password"));

    drop(lab.json(&["wifi", "network", "mobility-domain", "network-2", "1a2b"])?);
    assert!(lab.fake.running_config_text().contains("ft mdid 1a2b"));
    let invalid = lab.run(&["wifi", "network", "mobility-domain", "network-2", "12"])?;
    assert_eq!(invalid.code, 4_i32, "{invalid:?}");
    drop(lab.json(&["wifi", "network", "mobility-domain", "network-2", "--clear"])?);
    assert!(!lab.fake.running_config_text().contains("ft mdid"));
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ft_key_and_a_new_networks_password_never_reach_the_output_or_the_audit() -> TestResult
{
    let (old, new, password) = (marker("old-key"), marker("new-key"), marker("new-password"));
    let lab = Lab::spawn("").await?;
    seed(&lab, &old, &marker("password"));
    let key_file = lab.env.write("ft-key", &new)?;
    let key_path = key_file.to_str().ok_or("non-UTF-8 path")?;
    let password_file = lab.env.write("network-password", &password)?;
    let password_path = password_file.to_str().ok_or("non-UTF-8 path")?;

    let key = lab.run(&[
        "--json",
        "--password-file",
        key_path,
        "wifi",
        "network",
        "ft-key",
        "network-1",
    ])?;
    let added = lab.run(&[
        "--json",
        "--password-file",
        password_path,
        "wifi",
        "network",
        "add",
        "network-3",
        "ssid-3",
        "--segment",
        "Bridge0",
        "--encryption",
        "wpa3",
    ])?;
    let listed = lab.run(&["--json", "wifi", "network", "list"])?;

    for run in [&key, &added, &listed] {
        assert_eq!(run.code, 0_i32, "{run:?}");
        let streams = format!("{}{}", run.stdout, run.stderr);
        assert!(
            !streams.contains(&new) && !streams.contains(&password) && !streams.contains(&old),
            "{streams}"
        );
    }
    let running = lab.fake.running_config_text();
    assert!(
        running.contains(&format!("ft iapp key {new}")) && running.contains("mws wlan network-3"),
        "{running}"
    );
    assert!(
        !running.contains(&password),
        "the router stores the password encoded"
    );
    let audit = lab.audit_text()?;
    assert!(
        !audit.contains(&new) && !audit.contains(&password) && !audit.contains(&old),
        "{audit}"
    );
    drop(lab.json(&["wifi", "network", "ft-key", "network-1", "--clear"])?);
    assert!(!lab.fake.running_config_text().contains(&new));
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_a_network_needs_the_management_confirmation_and_takes_only_its_group()
-> TestResult {
    let lab = Lab::spawn("").await?;
    seed(&lab, &marker("key"), &marker("password"));

    let unconfirmed = lab.run(&["wifi", "network", "remove", "network-1"])?;
    assert_eq!(unconfirmed.code, 10_i32, "{unconfirmed:?}");
    assert!(
        lab.fake
            .running_config_text()
            .contains("mws wlan network-1")
    );
    drop(lab.json(&["--yes", "wifi", "network", "remove", "network-1"])?);
    let running = lab.fake.running_config_text();
    assert!(
        !running.contains("network-1") && running.contains("network-2"),
        "{running}"
    );
    let again = lab.run(&["--yes", "wifi", "network", "remove", "network-1"])?;
    assert_eq!(again.code, 4_i32, "{again:?}");
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn radio_options_apply_to_a_radio_and_are_refused_for_anything_else() -> TestResult {
    let lab = Lab::spawn("").await?;

    drop(lab.json(&[
        "wifi",
        "radio-option",
        "--radio",
        "WifiMaster1",
        "target-wake-time",
        "on",
    ])?);
    drop(lab.json(&["wifi", "radio-standard", "--radio", "WifiMaster1", "N"])?);
    let running = lab.fake.running_config_text();
    assert!(
        running.contains("target-waketime") && running.contains("compatibility N"),
        "{running}"
    );
    let radios = lab.json(&["wifi", "radios"])?;
    assert_eq!(
        radios
            .get("WifiMaster1")
            .and_then(|radio| radio.pointer("/options/switches/target-wake-time")),
        Some(&Value::Bool(true)),
        "{radios}"
    );
    let refused = lab.run(&[
        "wifi",
        "radio-option",
        "--radio",
        "WifiMaster0/AccessPoint0",
        "tx-burst",
        "on",
    ])?;
    assert_eq!(refused.code, 4_i32, "{refused:?}");
    let annex = lab.run(&["wifi", "radio-standard", "--radio", "WifiMaster1", "ac"])?;
    assert_eq!(annex.code, 4_i32, "{annex:?}");
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_only_role_reads_networks_and_changes_nothing() -> TestResult {
    let lab = Lab::spawn("role = \"viewer\"").await?;
    seed(&lab, &marker("key"), &marker("password"));
    let before = lab.fake.running_config_text();
    let password = lab.env.write("network-password", &marker("new-password"))?;
    let password_path = password.to_str().ok_or("non-UTF-8 path")?;

    for command in [
        &[
            "wifi",
            "network",
            "option",
            "network-1",
            "protected-setup",
            "on",
        ][..],
        &["wifi", "network", "mobility-domain", "network-1", "1a2b"],
        &["wifi", "network", "ft-key", "network-1", "--clear"],
        &[
            "--password-file",
            password_path,
            "wifi",
            "network",
            "add",
            "network-7",
            "ssid-7",
            "--segment",
            "Bridge0",
        ],
        &["wifi", "network", "remove", "network-2"],
        &[
            "wifi",
            "radio-option",
            "--radio",
            "WifiMaster0",
            "tx-burst",
            "on",
        ],
    ] {
        let refused = lab.run(command)?;
        assert_eq!(refused.code, 10_i32, "{command:?}: {refused:?}");
        assert_eq!(
            lab.fake.request_count(),
            0,
            "{command:?}: refused before any request"
        );
    }
    let listed = lab.run(&["--json", "wifi", "network", "list"])?;
    assert_eq!(listed.code, 0_i32, "{listed:?}");
    assert_eq!(lab.fake.running_config_text(), before, "nothing was sent");
    lab.shutdown().await
}
