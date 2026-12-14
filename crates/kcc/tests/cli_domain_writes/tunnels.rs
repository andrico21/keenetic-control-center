//! `kcc vpn tunnel-add`, `tunnel-remove`, `tunnel-enable` and `tunnel-list`.
//!
//! The values the planner refuses are refused before anything is sent, a refused line leaves no
//! connection on the router with the exit code and the sentence that say so, a removal takes only
//! a connection the router lists under exactly that name, and neither the server nor the password
//! reaches any output or the audit trail.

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

/// The host name of the planted server.
fn server() -> String {
    format!("{}.example.test", marker("server"))
}

/// The parser lines the router received.
fn lines_sent(lab: &Lab) -> usize {
    lab.fake
        .request_log()
        .iter()
        .flat_map(RequestRecord::commands)
        .count()
}

/// The ids of the connections `kcc vpn tunnel-list` shows.
fn listed(lab: &Lab) -> Result<Vec<String>, Box<dyn Error>> {
    let rows = lab.json(&["vpn", "tunnel-list"])?;
    Ok(rows
        .as_array()
        .ok_or("a list")?
        .iter()
        .filter_map(|row| row.get("id").and_then(Value::as_str))
        .map(str::to_owned)
        .collect())
}

/// Each line of an addition is refused in turn: the CLI exits with the router code, says the
/// connection was created and removed again, and the router lists none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_line_of_an_added_connection_leaves_none_and_the_cli_says_so() -> TestResult {
    let said = tr_named(Locale::En, keys::DOMAINS_TUNNEL_REMOVED, "PPTP0");
    for refused in [
        "interface PPTP0",
        " peer",
        "authentication identity",
        "authentication password",
        "PPTP0 up",
    ] {
        let lab = Lab::with_faults(
            "",
            FaultInjection::default().fail_parse_matching(refused, 1),
        )
        .await?;
        let password = lab.env.write("tunnel-password", &marker("password"))?;
        let path = password.to_str().ok_or("non-UTF-8 path")?;

        let run = lab.run(&[
            "--lang",
            "en",
            "--password-file",
            path,
            "vpn",
            "tunnel-add",
            "pptp",
            "PPTP0",
            "--peer",
            &server(),
            "--login",
            "user-5",
            "--up",
        ])?;

        assert_eq!(run.code, 6_i32, "{refused}: {run:?}");
        assert!(run.stderr.contains(&said), "{refused}: {run:?}");
        assert_eq!(listed(&lab)?, Vec::<String>::new(), "{refused}");
        assert!(
            !lab.fake.running_config_text().contains("PPTP0"),
            "{refused}"
        );
        lab.shutdown().await?;
    }
    Ok(())
}

/// A connection is added, listed, brought down and removed, and neither the server nor the
/// password is in any output or in the audit trail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_is_added_switched_and_removed_without_its_secrets() -> TestResult {
    let lab = Lab::spawn("").await?;
    let password = marker("password");
    let file = lab.env.write("tunnel-password", &password)?;
    let path = file.to_str().ok_or("non-UTF-8 path")?;

    let added = lab.run(&[
        "--password-file",
        path,
        "vpn",
        "tunnel-add",
        "pptp",
        "PPTP0",
        "--peer",
        &server(),
        "--login",
        "user-5",
        "--up",
    ])?;
    assert_eq!(added.code, 0_i32, "{added:?}");
    let rows = lab.json(&["vpn", "tunnel-list"])?;
    let down = lab.run(&["--yes", "vpn", "tunnel-enable", "PPTP0", "off"])?;
    let removed = lab.run(&["--yes", "vpn", "tunnel-remove", "PPTP0"])?;
    let left = listed(&lab)?;
    let audit = lab.audit_text()?;

    for text in [
        format!("{added:?}"),
        rows.to_string(),
        format!("{down:?}"),
        format!("{removed:?}"),
        audit,
    ] {
        assert!(
            !text.contains(&server()) && !text.contains(&password),
            "{text}"
        );
    }
    assert_eq!((down.code, removed.code, left), (0_i32, 0_i32, Vec::new()));
    lab.shutdown().await
}

/// Values the planner refuses are refused by the CLI before any line is sent, with the
/// validation exit code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn values_the_planner_refuses_are_refused_by_the_cli_before_any_line_is_sent() -> TestResult {
    let lab = Lab::spawn("").await?;
    let file = lab.env.write("tunnel-password", &marker("password"))?;
    let path = file.to_str().ok_or("non-UTF-8 path")?;
    for arguments in [
        vec![
            "vpn",
            "tunnel-add",
            "pptp",
            "pptp0",
            "--peer",
            "host.example.test",
            "--login",
            "user-5",
        ],
        vec![
            "vpn",
            "tunnel-add",
            "pptp",
            "PPTP0",
            "--peer",
            "a;b",
            "--login",
            "user-5",
        ],
        vec![
            "vpn",
            "tunnel-add",
            "pptp",
            "PPTP0",
            "--peer",
            "host.example.test",
        ],
        vec![
            "vpn",
            "tunnel-add",
            "gre",
            "Gre0",
            "--peer",
            "host.example.test",
        ],
    ] {
        let mut full = vec!["--password-file", path];
        full.extend(arguments.iter().copied());
        let run = lab.run(&full)?;
        assert_eq!(run.code, 4_i32, "{arguments:?} {run:?}");
    }
    assert_eq!(lines_sent(&lab), 0);
    assert_eq!(listed(&lab)?, Vec::<String>::new());
    lab.shutdown().await
}

/// A removal and a switch name a connection exactly as the router lists it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_names_the_connection_exactly_as_the_router_lists_it() -> TestResult {
    let lab = Lab::spawn("").await?;
    assert!(lab.fake.configure("interface PPTP0"));
    let before = lines_sent(&lab);
    for name in ["pptp0", "PPTP1", "PPTP"] {
        for arguments in [
            vec!["--yes", "vpn", "tunnel-remove", name],
            vec!["--yes", "vpn", "tunnel-enable", name, "off"],
        ] {
            let run = lab.run(&arguments)?;
            assert_ne!(run.code, 0_i32, "{arguments:?} {run:?}");
        }
    }
    assert_eq!(lines_sent(&lab), before);
    assert_eq!(listed(&lab)?, ["PPTP0"]);
    lab.shutdown().await
}
