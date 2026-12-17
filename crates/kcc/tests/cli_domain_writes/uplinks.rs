//! `kcc wifi uplink list|connect|forget|wps|wps-status`.
//!
//! The values the planner refuses are refused before anything is sent, a refused line leaves no
//! half-made station with the exit code and the sentence that say so, a forget takes only a
//! station the router lists under exactly that name, and the password reaches no output or the
//! audit trail.

use core::error::Error;
use std::process;

use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_testkit::{FaultInjection, RequestRecord};
use serde_json::Value;

use super::{lab::Lab, support::TestResult};

/// The station every test connects.
const STATION: &str = "WifiMaster0/WifiStation0";

/// A password no output or audit entry carries unless it was planted.
fn password() -> String {
    format!("planted-password-{}", process::id())
}

/// The parser lines the router received.
fn lines_sent(lab: &Lab) -> usize {
    lab.fake
        .request_log()
        .iter()
        .flat_map(RequestRecord::commands)
        .count()
}

/// Whether `kcc wifi uplink list` shows the station as holding a network.
fn configured(lab: &Lab) -> Result<bool, Box<dyn Error>> {
    let rows = lab.json(&["wifi", "uplink", "list"])?;
    Ok(rows.as_array().ok_or("a list")?.iter().any(|row| {
        row.get("id").and_then(Value::as_str) == Some(STATION)
            && row.get("ssid").and_then(Value::as_str).is_some()
    }))
}

/// Each line of a connection is refused in turn: the CLI exits with the router code, says the
/// connection was made and cleared again, and the station holds none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_line_of_a_connection_leaves_none_and_the_cli_says_so() -> TestResult {
    let said = tr_named(Locale::En, keys::DOMAINS_UPLINK_REMOVED, STATION);
    for refused in [
        " ssid",
        " encryption wpa2",
        " authentication wpa-psk",
        "WifiStation0 up",
    ] {
        let lab = Lab::with_faults(
            "",
            FaultInjection::default().fail_parse_matching(refused, 1),
        )
        .await?;
        let file = lab.env.write("uplink-password", &password())?;
        let path = file.to_str().ok_or("non-UTF-8 path")?;

        let run = lab.run(&[
            "--lang",
            "en",
            "--yes",
            "--password-file",
            path,
            "wifi",
            "uplink",
            "connect",
            STATION,
            "ssid-5",
        ])?;

        assert_eq!(run.code, 6_i32, "{refused}: {run:?}");
        assert!(run.stderr.contains(&said), "{refused}: {run:?}");
        assert!(!configured(&lab)?, "{refused}");
        lab.shutdown().await?;
    }
    Ok(())
}

/// The arguments of the connection of `STATION` to `ssid-5`, with the password in `path`.
const fn connect_args(path: &str) -> [&str; 10] {
    [
        "--lang",
        "en",
        "--yes",
        "--password-file",
        path,
        "wifi",
        "uplink",
        "connect",
        STATION,
        "ssid-5",
    ]
}

/// How many requests a clean connection makes before the request that sends a line holding
/// `needle`.
async fn requests_before_line(needle: &str) -> TestResult<u64> {
    let lab = Lab::spawn("").await?;
    let file = lab.env.write("uplink-password", &password())?;
    let path = file.to_str().ok_or("non-UTF-8 path")?;
    let run = lab.run(&connect_args(path))?;
    let before = lab.fake.request_log().iter().position(|record| {
        record
            .commands()
            .flatten()
            .any(|line| line.contains(needle))
    });
    lab.shutdown().await?;
    assert_eq!(run.code, 0_i32, "{run:?}");
    Ok(u64::try_from(
        before.ok_or("the clean connection sends that line")?,
    )?)
}

/// Each way a connection can fail: the CLI exits non-zero and says what the router holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_outcome_of_a_failed_connection_is_said_by_the_cli() -> TestResult {
    let build = requests_before_line(" ssid ").await?;
    let enabling = requests_before_line(" up").await?;
    let refuse = |lines: &[&str]| {
        lines
            .iter()
            .fold(FaultInjection::default(), |faults, line| {
                faults.fail_parse_matching(*line, 1)
            })
    };
    for (faults, key) in [
        (
            refuse(&[" ssid", " encryption wpa2", " authentication wpa-psk"]),
            keys::DOMAINS_UPLINK_NOT_MADE,
        ),
        (
            refuse(&[" authentication wpa-psk", "no interface"]),
            keys::DOMAINS_UPLINK_NOT_REMOVED,
        ),
        (
            refuse(&["WifiStation0 up", "no interface"]),
            keys::DOMAINS_UPLINK_NOT_REMOVED_UP,
        ),
        (
            FaultInjection::default().fail_after_requests(build),
            keys::DOMAINS_UPLINK_UNREAD,
        ),
        (
            FaultInjection::default().fail_after_requests(enabling),
            keys::DOMAINS_UPLINK_UNREAD_UP,
        ),
    ] {
        let said = tr_named(Locale::En, key, STATION);
        let lab = Lab::with_faults("", faults).await?;
        let file = lab.env.write("uplink-password", &password())?;
        let path = file.to_str().ok_or("non-UTF-8 path")?;

        let run = lab.run(&connect_args(path))?;

        assert_ne!(run.code, 0_i32, "{said}: {run:?}");
        assert!(run.stderr.contains(&said), "{said}: {run:?}");
        lab.shutdown().await?;
    }
    Ok(())
}

/// A station is connected, listed, started on WPS and forgotten, and the password is in no
/// output or in the audit trail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_station_is_connected_and_forgotten_without_its_password() -> TestResult {
    let lab = Lab::spawn("").await?;
    let secret = password();
    let file = lab.env.write("uplink-password", &secret)?;
    let path = file.to_str().ok_or("non-UTF-8 path")?;

    let added = lab.run(&[
        "--yes",
        "--password-file",
        path,
        "wifi",
        "uplink",
        "connect",
        STATION,
        "ssid-5",
        "--provider",
        "provider-5",
    ])?;
    assert_eq!(added.code, 0_i32, "{added:?}");
    let rows = lab.json(&["wifi", "uplink", "list"])?;
    let wps = lab.run(&["--yes", "wifi", "uplink", "wps", STATION])?;
    let status = lab.run(&["wifi", "uplink", "wps-status", STATION])?;
    let forgotten = lab.run(&["--yes", "wifi", "uplink", "forget", STATION])?;
    let left = configured(&lab)?;
    let audit = lab.audit_text()?;

    for text in [
        format!("{added:?}"),
        rows.to_string(),
        format!("{wps:?}"),
        format!("{status:?}"),
        format!("{forgotten:?}"),
        audit,
    ] {
        assert!(!text.contains(&secret), "{text}");
    }
    assert_eq!(
        (wps.code, status.code, forgotten.code),
        (0_i32, 0_i32, 0_i32)
    );
    assert!(!left, "the connection is forgotten");
    lab.shutdown().await
}

/// A network name, a security or a station the planner refuses sends nothing, and a forget
/// names the station exactly as the router lists it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn values_the_planner_refuses_and_inexact_names_send_nothing() -> TestResult {
    let lab = Lab::spawn("").await?;
    let file = lab.env.write("uplink-password", "short")?;
    let path = file.to_str().ok_or("non-UTF-8 path")?;
    let before = lines_sent(&lab);

    let short = lab.run(&[
        "--yes",
        "--password-file",
        path,
        "wifi",
        "uplink",
        "connect",
        STATION,
        "ssid-5",
    ])?;
    let inexact = lab.run(&[
        "--yes",
        "wifi",
        "uplink",
        "forget",
        "wifimaster0/wifistation0",
    ])?;
    let exact_wps = lab.run(&["--yes", "wifi", "uplink", "wps", "WifiStation0"])?;
    let sent = lines_sent(&lab);

    for run in [&short, &inexact, &exact_wps] {
        assert_ne!(run.code, 0_i32, "{run:?}");
    }
    assert_eq!(sent, before);
    lab.shutdown().await
}
