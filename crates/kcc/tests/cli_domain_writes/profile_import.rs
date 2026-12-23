//! `kcc vpn import` and `kcc wan host-uniq` against a fake router that reports KeeneticOS 5.2.
//!
//! The profile address is a secret: it comes from the password file and is in no output or audit
//! entry; one the planner refuses sends nothing. The Host-Uniq tag is read, set and cleared.

use std::process;

use kcc_testkit::{FakeRouter, FakeRouterBuilder, RequestRecord, model::Profile};
use serde_json::Value;

use super::{lab::Lab, support::TestResult};

/// The address a profile is planted at, with a token in its query.
fn address() -> String {
    format!(
        "https://profiles.example.test/p/planted-path-{pid}?token=planted-token-{pid}",
        pid = process::id()
    )
}

/// A fake that reports 5.2.2.
fn router() -> FakeRouterBuilder {
    FakeRouter::builder(Profile::default()).firmware("5.2.2", "5.02.C.2.0-1")
}

/// The parser lines the router received.
fn lines_sent(lab: &Lab) -> usize {
    lab.fake
        .request_log()
        .iter()
        .flat_map(RequestRecord::commands)
        .count()
}

/// A profile is imported from the address in the password file and brought up; the address is in
/// no output and no audit entry, and an address the planner refuses sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_is_imported_from_the_password_file_and_its_address_is_never_shown() -> TestResult
{
    let url = address();
    let lab = Lab::with_builder("", router()).await?;
    let file = lab.env.write("profile-url", &url)?;
    let path = file.to_str().ok_or("non-UTF-8 path")?;

    let imported = lab.run(&[
        "--password-file",
        path,
        "vpn",
        "import",
        "openvpn",
        "OpenVPN0",
        "--up",
    ])?;
    let rows = lab.json(&["vpn", "tunnel-list"])?;
    let audit = lab.audit_text()?;

    assert_eq!(imported.code, 0_i32, "{imported:?}");
    assert_eq!(
        rows.as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| row.get("id").and_then(Value::as_str))
            .collect::<Vec<_>>(),
        ["OpenVPN0"]
    );
    for shown in [&imported.stdout, &imported.stderr, &audit] {
        assert!(
            !shown.contains(&url) && !shown.contains("planted-token"),
            "{shown}"
        );
    }
    lab.shutdown().await?;

    let refusing = Lab::with_builder("", router()).await?;
    let bad = refusing.env.write(
        "profile-url",
        "https://user:planted-word@profiles.example.test/p",
    )?;
    let bad_path = bad.to_str().ok_or("non-UTF-8 path")?;
    let before = lines_sent(&refusing);
    let refused = refusing.run(&[
        "--password-file",
        bad_path,
        "vpn",
        "import",
        "wireguard",
        "Wireguard1",
    ])?;
    assert_eq!(refused.code, 4_i32, "{refused:?}");
    assert!(
        !refused.stdout.contains("planted-word") && !refused.stderr.contains("planted-word"),
        "{refused:?}"
    );
    assert_eq!(lines_sent(&refusing), before);
    refusing.shutdown().await
}

/// The tag of a PPPoE connection is listed, set in lower case, and cleared; a tag that breaks the
/// rule is refused with nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_uniq_tag_is_listed_set_and_cleared() -> TestResult {
    let lab = Lab::with_builder("", router()).await?;
    assert!(
        lab.fake
            .configure("interface PPPoE0 authentication password planted-password")
    );

    let before = lines_sent(&lab);
    let refused = lab.run(&["wan", "host-uniq", "PPPoE0", "0a1"])?;
    assert_eq!(refused.code, 4_i32, "{refused:?}");
    assert_eq!(lines_sent(&lab), before);

    let set = lab.run(&["wan", "host-uniq", "PPPoE0", "0A1B"])?;
    assert_eq!(set.code, 0_i32, "{set:?}");
    let listed = lab.json(&["wan", "host-uniq-list"])?;
    assert_eq!(
        listed,
        serde_json::json!([{"id": "PPPoE0", "host_uniq": "0a1b"}])
    );
    let cleared = lab.run(&["wan", "host-uniq-clear", "PPPoE0"])?;
    assert_eq!(cleared.code, 0_i32, "{cleared:?}");
    let after = lab.json(&["wan", "host-uniq-list"])?;
    assert_eq!(
        after,
        serde_json::json!([{"id": "PPPoE0", "host_uniq": null}])
    );
    lab.shutdown().await
}

/// The connection type and connect time of a connection are listed, set and reset; a time out of
/// range is refused with nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_is_made_on_demand_and_its_connect_time_set_and_reset() -> TestResult {
    let lab = Lab::with_builder("", router()).await?;
    for line in [
        "interface PPPoE0 authentication password planted-password",
        "interface PPPoE0 ip global 700",
    ] {
        assert!(lab.fake.configure(line));
    }
    let row = |listed: Value| {
        listed
            .as_array()
            .and_then(|rows| {
                rows.iter()
                    .find(|row| row.get("id") == Some(&serde_json::json!("PPPoE0")))
            })
            .cloned()
    };

    let before = lines_sent(&lab);
    let refused = lab.run(&["wan", "on-demand-timeout", "PPPoE0", "5"])?;
    assert_eq!(refused.code, 4_i32, "{refused:?}");
    assert_eq!(lines_sent(&lab), before);

    for command in [
        &["wan", "on-demand", "PPPoE0", "on"][..],
        &["wan", "on-demand-timeout", "PPPoE0", "45"],
    ] {
        let done = lab.run(command)?;
        assert_eq!(done.code, 0_i32, "{done:?}");
    }
    assert_eq!(
        row(lab.json(&["wan", "on-demand-list"])?),
        Some(serde_json::json!({"id": "PPPoE0", "on_demand": true, "timeout": 45_i64}))
    );
    for command in [
        &["wan", "on-demand", "PPPoE0", "off"][..],
        &["wan", "on-demand-timeout-reset", "PPPoE0"],
    ] {
        let done = lab.run(command)?;
        assert_eq!(done.code, 0_i32, "{done:?}");
    }
    assert_eq!(
        row(lab.json(&["wan", "on-demand-list"])?),
        Some(serde_json::json!({"id": "PPPoE0", "on_demand": false, "timeout": null}))
    );
    lab.shutdown().await
}
