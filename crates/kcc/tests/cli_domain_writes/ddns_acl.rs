//! Dynamic DNS and wireless access list commands.
//!
//! The profile password reaches the router only through a file or a prompt, a value that is
//! not valid is refused before anything is sent, and a change that can shut a client out
//! asks for `--yes`.

use std::process;

use kcc_app::audit::read_entries;
use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_testkit::FaultInjection;
use serde_json::Value;

use super::{lab::Lab, support::TestResult};

/// The managed access point, which the segment kcc reaches the router through includes.
const MANAGED: &str = "WifiMaster0/AccessPoint0";

/// The access point no segment includes.
const OTHER: &str = "WifiMaster1/AccessPoint0";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_is_created_changed_and_removed_without_printing_its_password() -> TestResult {
    let lab = Lab::spawn("").await?;
    let secret = format!("cli-secret-{}", process::id());
    let file = lab.env.write("password", &secret)?;
    let path = file.to_str().ok_or("non-UTF-8 path")?;

    let created = lab.run(&[
        "--password-file",
        path,
        "dyndns",
        "create",
        "alpha",
        "--service",
        "NoIP",
        "--domain",
        "alpha.example.invalid",
        "--username",
        "user-1",
        "--password",
        "--send-address",
        "--minutes",
        "15",
    ])?;
    assert_eq!(created.code, 0_i32, "{created:?}");
    assert!(!created.stdout.contains(&secret) && !created.stderr.contains(&secret));
    let running = lab.fake.running_config_text();
    for expected in [
        "dyndns profile alpha",
        " type noip",
        " domain alpha.example.invalid",
        " username user-1",
        " send-address",
        " update-interval 0 days 0 hours 15 minutes 0 seconds",
        " password ns3 ",
    ] {
        assert!(running.contains(expected), "{expected}: {running}");
    }
    assert!(!running.contains(&secret));

    let listed = lab.json(&["dyndns", "profiles"])?;
    let profile = listed
        .as_array()
        .and_then(|rows| rows.first())
        .ok_or("one profile")?;
    assert_eq!(profile.get("name"), Some(&Value::from("alpha")));
    assert_eq!(profile.get("password-set"), Some(&Value::from(true)));
    assert!(!listed.to_string().contains(&secret));
    assert_eq!(
        lab.json(&["dyndns", "updaters"])?.as_array().map(Vec::len),
        Some(12)
    );
    assert!(lab.json(&["dyndns", "state"])?.as_array().is_some());

    drop(lab.json(&["dyndns", "domain", "alpha", "next.example.invalid"])?);
    drop(lab.json(&["dyndns", "send-address", "alpha", "off"])?);
    drop(lab.json(&["dyndns", "update-interval", "alpha", "--clear"])?);
    let changed = lab.fake.running_config_text();
    assert!(
        changed.contains(" domain next.example.invalid"),
        "{changed}"
    );
    assert!(!changed.contains("send-address") && !changed.contains("update-interval"));
    assert!(!lab.audit_text()?.contains(&secret));

    drop(lab.json(&["dyndns", "remove", "alpha"])?);
    assert!(!lab.fake.running_config_text().contains("dyndns profile"));
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_that_is_not_valid_exits_with_the_validation_code_and_sends_nothing() -> TestResult
{
    let lab = Lab::spawn("").await?;
    let before = lab.fake.running_config_text();
    let multicast = format!("{}:00:5e:00:00:01", "01");
    for args in [
        vec![
            "dyndns",
            "create",
            "bad name",
            "--service",
            "noip",
            "--domain",
            "a.example.invalid",
        ],
        vec![
            "dyndns",
            "create",
            "alpha",
            "--service",
            "noip",
            "--domain",
            "a..b",
        ],
        vec![
            "dyndns",
            "create",
            "alpha",
            "--service",
            "dynu",
            "--domain",
            "a.example.invalid",
        ],
        vec![
            "dyndns",
            "create",
            "alpha",
            "--service",
            "noip",
            "--domain",
            "a.example.invalid",
            "--seconds",
            "10",
        ],
        vec!["dyndns", "domain", "ghost", "a.example.invalid"],
        vec!["dyndns", "domain", "alpha"],
        vec!["wifi", "acl", "add", OTHER, multicast.as_str()],
        vec!["wifi", "acl", "add", "Bridge9", "02:00:00:00:00:01"],
        vec!["wifi", "acl", "remove", OTHER, "02:00:00:00:00:01"],
    ] {
        let run = lab.run(&args)?;
        assert_ne!(run.code, 0_i32, "{args:?}: {run:?}");
        assert_eq!(
            lab.fake.running_config_text(),
            before,
            "{args:?}: nothing sent"
        );
    }
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_access_list_is_read_and_changed_and_a_lockout_needs_yes() -> TestResult {
    let lab = Lab::spawn("").await?;
    drop(lab.json(&["wifi", "acl", "add", OTHER, "02:00:00:00:00:AB"])?);
    drop(lab.json(&["wifi", "acl", "type", OTHER, "permit"])?);
    let listed = lab.json(&["wifi", "acl", "list"])?.to_string();
    assert!(
        listed.contains("02:00:00:00:00:ab") && listed.contains("permit"),
        "{listed}"
    );
    let running = lab.fake.running_config_text();
    assert!(running.contains("mac access-list type permit"), "{running}");

    // On the managed access point a whitelist can shut kcc's own client out: it asks first.
    let unconfirmed = lab.run(&["wifi", "acl", "type", MANAGED, "permit"])?;
    assert_eq!(unconfirmed.code, 10_i32, "{unconfirmed:?}");
    let refused = read_entries(&lab.env.state_dir())?;
    assert!(
        refused.iter().any(|entry| entry.action == "cli.refused"
            && entry.params_redacted == serde_json::json!({"reason": "confirm_required"})),
        "{refused:?}"
    );
    assert!(
        !lab.fake
            .running_config_text()
            .contains("WifiMaster0/AccessPoint0\n mac access-list type")
    );
    drop(lab.json(&["--yes", "wifi", "acl", "type", MANAGED, "permit"])?);

    drop(lab.json(&["wifi", "acl", "remove", OTHER, "02:00:00:00:00:AB"])?);
    drop(lab.json(&["wifi", "acl", "add", OTHER, "02:00:00:00:00:01"])?);
    drop(lab.json(&["wifi", "acl", "add", OTHER, "02:00:00:00:00:02"])?);
    drop(lab.json(&["wifi", "acl", "clear", OTHER])?);
    let after = lab.fake.running_config_text();
    assert!(!after.contains("address 02:00:00:00:00:01"), "{after}");
    assert!(
        after.contains("mac access-list type permit"),
        "the type stays: {after}"
    );
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_addition_says_it_was_removed_again_and_leaves_no_profile() -> TestResult {
    let lab = Lab::with_faults(
        "",
        FaultInjection::default().fail_parse_matching("domain", 1),
    )
    .await?;

    // The username line is sent first and creates the profile; the domain line that follows
    // is refused, so the profile is made and then removed again.
    let run = lab.run(&[
        "dyndns",
        "create",
        "alpha",
        "--service",
        "noip",
        "--domain",
        "a.example.invalid",
        "--username",
        "user-1",
    ])?;

    assert_ne!(run.code, 0_i32, "{run:?}");
    assert!(
        run.stderr
            .contains(&tr_named(Locale::En, keys::DOMAINS_DYNDNS_REMOVED, "alpha")),
        "{run:?}"
    );
    assert!(
        !lab.fake.running_config_text().contains("dyndns profile"),
        "nothing is left"
    );
    lab.shutdown().await
}
