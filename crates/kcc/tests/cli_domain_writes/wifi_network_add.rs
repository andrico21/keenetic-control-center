//! `kcc wifi network add`: the values the router would refuse are refused before anything is
//! sent, and a refused line leaves no network on the router, with the exit code and the
//! sentence that say so.

use core::error::Error;
use std::process;

use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_testkit::{FaultInjection, RequestRecord};
use serde_json::Value;

use super::{lab::Lab, support::TestResult};

/// A marker that no output or audit entry carries unless it was planted.
fn marker(kind: &str) -> String {
    format!("planted-{kind}-{}", process::id())
}

/// The parser lines the router received.
fn lines_sent(lab: &Lab) -> usize {
    lab.fake
        .request_log()
        .iter()
        .flat_map(RequestRecord::commands)
        .count()
}

/// The ids of the networks `kcc wifi network list` shows.
fn listed(lab: &Lab) -> Result<Vec<String>, Box<dyn Error>> {
    let networks = lab.json(&["wifi", "network", "list"])?;
    Ok(networks
        .as_array()
        .ok_or("a list")?
        .iter()
        .filter_map(|network| network.get("id").and_then(Value::as_str))
        .map(str::to_owned)
        .collect())
}

/// Each of the seven lines of an addition is refused in turn: the CLI exits with the router
/// code, says the network was created and removed again, and the router lists none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_line_of_an_added_network_leaves_none_and_the_cli_says_so() -> TestResult {
    let said = tr_named(Locale::En, keys::DOMAINS_WIFI_NETWORK_REMOVED, "network-5");
    for refused in [
        "mws wlan network-5",
        " ssid name",
        "wpa psk",
        " encryption wpa3",
        " bind Bridge0",
        " band all",
        "network-5 enable",
    ] {
        let lab = Lab::with_faults(
            "",
            FaultInjection::default().fail_parse_matching(refused, 1),
        )
        .await?;
        let password = lab.env.write("network-password", &marker("password"))?;
        let password_path = password.to_str().ok_or("non-UTF-8 path")?;

        let run = lab.run(&[
            "--lang",
            "en",
            "--password-file",
            password_path,
            "wifi",
            "network",
            "add",
            "network-5",
            "ssid-5",
            "--segment",
            "Bridge0",
            "--encryption",
            "wpa3",
        ])?;

        assert_eq!(run.code, 6_i32, "{refused}: {run:?}");
        assert!(run.stderr.contains(&said), "{refused}: {run:?}");
        assert_eq!(listed(&lab)?, Vec::<String>::new(), "{refused}");
        assert!(
            !lab.fake.running_config_text().contains("network-5"),
            "{refused}"
        );
        lab.shutdown().await?;
    }
    Ok(())
}

/// Values the router would refuse are refused by the CLI before any line is sent.
///
/// The exit code is the validation one: 64 characters that are not hexadecimal, 40 two-byte
/// characters, a 33-byte name, and an id with a slash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn values_the_router_would_refuse_are_refused_by_the_cli_before_any_line_is_sent()
-> TestResult {
    let lab = Lab::spawn("").await?;
    let good = marker("password");
    for (password, ssid, id) in [
        ("g".repeat(64), "ssid-5".to_owned(), "network-5"),
        ("\u{e9}".repeat(40), "ssid-5".to_owned(), "network-5"),
        (good.clone(), "s".repeat(33), "network-5"),
        (good.clone(), "ssid-5".to_owned(), "network/5"),
    ] {
        let file = lab.env.write("network-password", &password)?;
        let path = file.to_str().ok_or("non-UTF-8 path")?;
        let run = lab.run(&[
            "--password-file",
            path,
            "wifi",
            "network",
            "add",
            id,
            &ssid,
            "--segment",
            "Bridge0",
        ])?;
        assert_eq!(run.code, 4_i32, "{id} {run:?}");
        assert_eq!(lines_sent(&lab), 0, "{id}");
    }
    assert_eq!(listed(&lab)?, Vec::<String>::new());
    lab.shutdown().await
}
