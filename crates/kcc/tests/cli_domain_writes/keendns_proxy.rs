//! `kcc keendns add-proxy` and `set-proxy`: a published web application is added as a build
//! and a publishing, changed on a listed entry, and what a refusal leaves is said.

use kcc_i18n::{bundle::tr_named, keys, locale::Locale};
use kcc_testkit::FaultInjection;

use super::{lab::Lab, support::TestResult};

/// The lines the router was sent, reads excluded.
fn written(lab: &Lab) -> Vec<String> {
    lab.fake
        .request_log()
        .iter()
        .flat_map(|record| record.commands().flatten().map(str::to_owned))
        .filter(|line| !line.starts_with("show ") && !line.contains("fail-safe timer"))
        .collect()
}

/// The arguments that add the entry `blog` asking for `access`.
const fn add(access: &'static str) -> [&'static str; 14] {
    [
        "--yes",
        "keendns",
        "add-proxy",
        "blog",
        "--protocol",
        "https",
        "--host",
        "192.0.2.40",
        "--port",
        "8443",
        "--ssl-redirect",
        "--ndns-domain",
        "--access",
        access,
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_is_added_after_asking_in_two_changes() -> TestResult {
    let lab = Lab::spawn("").await?;
    let unconfirmed: Vec<&str> = add("password").into_iter().skip(1).collect();
    let asked = lab.run(&unconfirmed)?;
    assert_eq!(asked.code, 10_i32, "{asked:?}");
    assert!(written(&lab).is_empty(), "nothing was sent");

    drop(lab.json(&add("password"))?);

    assert_eq!(
        written(&lab),
        [
            "ip http proxy blog",
            "ip http proxy blog upstream https 192.0.2.40 8443",
            "ip http proxy blog ssl redirect",
            "ip http proxy blog domain ndns",
            "ip http proxy blog security-level private",
            "ip http proxy blog auth",
            "ip http proxy blog security-level public",
        ]
    );
    let again = lab.run(&add("none"))?;
    assert_ne!(again.code, 0_i32, "a listed name is refused: {again:?}");
    let upper = lab.run(&[
        "--yes",
        "keendns",
        "add-proxy",
        "BLOG",
        "--protocol",
        "http",
        "--host",
        "192.0.2.40",
        "--port",
        "80",
    ])?;
    assert_ne!(upper.code, 0_i32, "a case variant is refused: {upper:?}");
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_line_removes_the_entry_again_and_says_so() -> TestResult {
    let faults = FaultInjection::default().fail_parse_matching("security-level public", 1);
    let lab = Lab::with_faults("", faults).await?;

    let outcome = lab.run(&add("unrestricted"))?;

    assert_ne!(outcome.code, 0_i32, "{outcome:?}");
    let running = lab.fake.running_config_text();
    assert!(!running.contains("ip http proxy blog"), "{running}");
    let said = tr_named(Locale::En, keys::DOMAINS_KEENDNS_ENTRY_REMOVED, "blog");
    assert!(
        outcome.stderr.contains(&said),
        "{said:?} not in {outcome:?}"
    );
    lab.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_is_changed_by_name_and_a_variant_or_ghost_sends_nothing() -> TestResult {
    let lab = Lab::spawn("").await?;
    for line in [
        "ip http proxy app-1",
        "ip http proxy app-1 upstream http 192.0.2.41 80",
    ] {
        assert!(lab.fake.configure(line), "{line}");
    }
    let unconfirmed = lab.run(&["keendns", "set-proxy", "app-1", "--ssl-redirect", "on"])?;
    assert_eq!(unconfirmed.code, 10_i32, "{unconfirmed:?}");

    drop(lab.json(&[
        "--yes",
        "keendns",
        "set-proxy",
        "app-1",
        "--protocol",
        "https",
        "--host",
        "192.0.2.42",
        "--port",
        "8443",
        "--ssl-redirect",
        "on",
    ])?);

    assert_eq!(
        written(&lab),
        [
            "ip http proxy app-1 upstream https 192.0.2.42 8443",
            "ip http proxy app-1 ssl redirect"
        ]
    );
    let before = written(&lab);
    for name in ["APP-1", "ghost"] {
        let refused = lab.run(&[
            "--yes",
            "keendns",
            "set-proxy",
            name,
            "--ssl-redirect",
            "off",
        ])?;
        assert_ne!(refused.code, 0_i32, "{name}: {refused:?}");
    }
    let partial = lab.run(&[
        "--yes",
        "keendns",
        "set-proxy",
        "app-1",
        "--host",
        "192.0.2.43",
    ])?;
    assert_ne!(
        partial.code, 0_i32,
        "a destination in part is refused: {partial:?}"
    );
    assert_eq!(written(&lab), before, "nothing more was sent");
    lab.shutdown().await
}
