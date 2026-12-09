//! The dynamic DNS commands change one option each: a service kcc cannot set is never
//! cleared by the change of another option, and it is cleared only by `--clear`.

use kcc_testkit::{Handle, RequestRecord};

use super::{lab::Lab, support::TestResult};

/// Every parser line the router received so far, in order.
fn lines(fake: &Handle) -> Vec<String> {
    fake.request_log()
        .iter()
        .flat_map(RequestRecord::commands)
        .map(|line| line.unwrap_or("<secret>").to_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_kcc_cannot_set_stays_when_another_option_is_changed() -> TestResult {
    let lab = Lab::spawn("").await?;
    for line in [
        "dyndns profile gamma type dynu",
        "dyndns profile gamma domain gamma.example.invalid",
    ] {
        assert!(lab.fake.configure(line), "{line}");
    }
    let before = lines(&lab.fake).len();

    for args in [
        vec!["dyndns", "domain", "gamma", "next.example.invalid"],
        vec!["dyndns", "username", "gamma", "user-1"],
        vec!["dyndns", "url", "gamma", "https://example.invalid/Path"],
        vec!["dyndns", "send-address", "gamma", "on"],
        vec!["dyndns", "update-interval", "gamma", "--minutes", "15"],
    ] {
        drop(lab.json(&args)?);
    }

    let sent = lines(&lab.fake);
    let new: Vec<&String> = sent.iter().skip(before).collect();
    assert_eq!(new.len(), 5, "one line per command: {new:?}");
    assert!(
        new.iter().all(|line| !line.starts_with("no ")),
        "nothing is cleared: {new:?}"
    );
    assert!(lab.fake.running_config_text().contains(" type dynu"));

    // Setting the service to one the catalog cannot set, or to nothing, sends nothing.
    let running = lab.fake.running_config_text();
    for args in [
        vec!["dyndns", "service", "gamma", "regru"],
        vec!["dyndns", "service", "gamma"],
    ] {
        let refused = lab.run(&args)?;
        assert_ne!(refused.code, 0_i32, "{args:?}: {refused:?}");
        assert_eq!(lab.fake.running_config_text(), running, "{args:?}");
    }
    assert_eq!(
        lines(&lab.fake).len(),
        before + 5,
        "no line for the refusals"
    );

    drop(lab.json(&["dyndns", "service", "gamma", "--clear"])?);
    assert!(!lab.fake.running_config_text().contains(" type "));
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_whitelist_over_an_empty_list_needs_yes_even_off_the_management_path() -> TestResult {
    let lab = Lab::spawn("").await?;
    let other = "WifiMaster1/AccessPoint0";
    let before = lab.fake.running_config_text();

    let unconfirmed = lab.run(&["wifi", "acl", "type", other, "permit"])?;

    assert_eq!(unconfirmed.code, 10_i32, "{unconfirmed:?}");
    assert_eq!(lab.fake.running_config_text(), before, "nothing sent");
    drop(lab.json(&["--yes", "wifi", "acl", "type", other, "permit"])?);
    assert!(
        lab.fake
            .running_config_text()
            .contains("mac access-list type permit")
    );

    // A list that names a client is set without asking.
    drop(lab.json(&["wifi", "acl", "type", other, "none"])?);
    drop(lab.json(&["wifi", "acl", "add", other, "02:00:00:00:00:01"])?);
    drop(lab.json(&["wifi", "acl", "type", other, "permit"])?);
    lab.shutdown().await
}
