//! `kcc-capture --no-config-download` against the fake router.
//!
//! With the flag no request whose path starts with `/ci/` reaches the router, the manifest
//! lists the two configuration downloads as skipped with `not-requested`, and everything else
//! is captured as before. Assertion messages never carry a planted value.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::{error::Error, time::Duration};
use std::{fs, path::Path};

use kcc_rci::RouterUrl;
use kcc_testkit::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, RequestRecord,
    capture::{Request, connect, downloads::Downloads, fetch, items},
    model::Profile,
};
use secrecy::SecretString;
use serde_json::{Value, json};
use tempfile::TempDir;

use super::{
    leaks::{CAPTURE, serve},
    paths::{lines, paths_args},
    tests::{TestResult, USER, allowed, planted_router, run_capture},
};

/// The two configuration downloads of the fixed list.
pub(super) const DOWNLOADS: [&str; 2] = ["running-config", "startup-config"];

/// The requests of `log` whose path starts with `/ci/`.
fn ci_requests(log: &[RequestRecord]) -> Vec<String> {
    lines(log)
        .into_iter()
        .filter(|line| {
            line.split_once(' ')
                .is_some_and(|(_, path)| path.starts_with("/ci/"))
        })
        .collect()
}

/// The manifest the run wrote below `scratch`.
pub(super) fn manifest(scratch: &Path) -> Result<Value, Box<dyn Error>> {
    let text = fs::read_to_string(scratch.join("out").join(CAPTURE).join("manifest.json"))?;
    Ok(serde_json::from_str(&text)?)
}

/// The manifest entry of the item `name`.
fn entry<'manifest>(manifest: &'manifest Value, name: &str) -> Option<&'manifest Value> {
    manifest
        .get("items")?
        .as_array()?
        .iter()
        .find(|item| item.get("name").and_then(Value::as_str) == Some(name))
}

/// Every request kind of the fixed list that reaches `/ci/` is one `Skip` leaves out, and
/// every other kind is one it reads.
///
/// Each kind is sent to the fake once, one after the other, and what reaches the log decides:
/// a kind that sent a `/ci/` request must not be admitted, one that did not must be. Both
/// downloads exist, so the check cannot pass on an empty set.
#[tokio::test(flavor = "multi_thread")]
async fn every_request_kind_that_reaches_ci_is_left_out_by_skip() -> TestResult {
    let (address, handle) = serve(FakeRouter::builder(Profile::default())).await?;
    let router = format!("http://{address}").parse::<RouterUrl>()?;
    let mut connection = connect(
        router,
        DEFAULT_LOGIN.to_owned(),
        SecretString::from(DEFAULT_PASSWORD.to_owned()),
        true,
    )
    .await?;
    connection.continuation_pause = Duration::ZERO;
    let mut requests: Vec<Request> = items().into_iter().map(|item| item.request).collect();
    requests.push(Request::InterfaceStat("GigabitEthernet0".to_owned()));
    let mut reaching = 0_usize;
    for request in &requests {
        let before = handle.request_log().len();
        drop(fetch(&connection, request).await);
        let log = handle.request_log();
        let sent = log.get(before..).unwrap_or_default();
        let reached = !ci_requests(sent).is_empty();
        assert_eq!(
            reached,
            !Downloads::Skip.admits(request),
            "reaches /ci/: {reached}, request kind {request:?}"
        );
        reaching += usize::from(reached);
    }
    handle.shutdown().await?;
    assert_eq!(reaching, DOWNLOADS.len(), "both downloads reached /ci/");
    Ok(())
}

/// With the flag no `/ci/` request is sent, the manifest says `not-requested` for the two
/// downloads, and the structured items and the self-check are unaffected.
///
/// The planted names of the structured items are still learned (`--identifiers-out` lists
/// them) and scrubbed, the statistics of every interface are read, and every request is one
/// the capture may send.
#[tokio::test(flavor = "multi_thread")]
async fn the_flag_sends_no_ci_request_and_the_manifest_says_not_requested() -> TestResult {
    let (address, handle) = planted_router().await?;
    let scratch = TempDir::new()?;
    let identifiers = scratch.path().join("identifiers.txt");
    let output = run_capture(
        address,
        scratch.path(),
        &[
            "--no-config-download".to_owned(),
            "--identifiers-out".to_owned(),
            identifiers.display().to_string(),
        ],
    )
    .await?;
    let log = handle.request_log();
    handle.shutdown().await?;
    assert!(output.status.success(), "{output:?}");
    assert!(!log.is_empty(), "the capture reached the router");
    assert_eq!(ci_requests(&log), Vec::<String>::new(), "no /ci/ request");
    assert!(
        log.iter().all(allowed),
        "only requests the capture may send"
    );
    let manifest = manifest(scratch.path())?;
    let directory = scratch.path().join("out").join(CAPTURE);
    for name in DOWNLOADS {
        let found = entry(&manifest, name).ok_or("a download is missing from the manifest")?;
        assert_eq!(
            found.get("skipped").and_then(Value::as_str),
            Some("not-requested"),
            "{name}"
        );
        assert!(found.get("file").is_none(), "{name} has no file");
        assert!(
            !directory.join(format!("{name}.txt")).exists(),
            "{name}.txt"
        );
    }
    let entries = manifest
        .get("items")
        .and_then(Value::as_array)
        .ok_or("no items")?;
    let unrequested = entries
        .iter()
        .filter(|found| found.get("skipped").and_then(Value::as_str) == Some("not-requested"))
        .count();
    assert_eq!(unrequested, DOWNLOADS.len(), "only the downloads");
    for name in ["show-version", "show-interface", "rci-root", "show-rc-user"] {
        assert!(
            entry(&manifest, name).is_some_and(|found| found.get("file").is_some()),
            "{name} has a file"
        );
    }
    let stats = entries
        .iter()
        .filter_map(|found| found.get("name").and_then(Value::as_str))
        .filter(|name| name.starts_with("show-interface-stat-"))
        .count();
    assert!(stats > 0, "the statistics of each interface are read");
    let listed = fs::read_to_string(&identifiers)?;
    assert!(
        listed.lines().any(|line| line == USER),
        "an identifier of a structured item is still learned"
    );
    Ok(())
}

/// Without the flag the two downloads are requested and written as before.
#[tokio::test(flavor = "multi_thread")]
async fn without_the_flag_both_downloads_are_requested_and_written() -> TestResult {
    let (address, handle) = planted_router().await?;
    let scratch = TempDir::new()?;
    let output = run_capture(address, scratch.path(), &[]).await?;
    let log = handle.request_log();
    handle.shutdown().await?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        ci_requests(&log),
        ["GET /ci/running-config.txt", "GET /ci/startup-config.txt"],
        "both downloads, in list order"
    );
    let manifest = manifest(scratch.path())?;
    for name in DOWNLOADS {
        assert!(
            entry(&manifest, name).is_some_and(|found| found.get("file").is_some()),
            "{name} has a file"
        );
    }
    Ok(())
}

/// The flag holds with a paths file: its paths are read, none of them reaches `/ci/`, and the
/// two downloads are still `not-requested`.
#[tokio::test(flavor = "multi_thread")]
async fn the_flag_holds_with_a_paths_file() -> TestResult {
    let builder = FakeRouter::builder(Profile::default())
        .rc_fixture("/mdns", json!({"reflector": {"marker": true}}))
        .show_fixture("ipv6/subnets", json!([{"id": 1_u8}]));
    let (address, handle) = serve(builder).await?;
    let scratch = TempDir::new()?;
    let mut extra = paths_args(
        scratch.path(),
        "show rc mdns\nshow sc mdns\nshow ipv6 subnets\n",
    )?;
    extra.push("--no-config-download".to_owned());
    let output = run_capture(address, scratch.path(), &extra).await?;
    let log = handle.request_log();
    handle.shutdown().await?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(ci_requests(&log), Vec::<String>::new(), "no /ci/ request");
    let manifest = manifest(scratch.path())?;
    for name in ["show-rc-mdns", "show-sc-mdns", "show-ipv6-subnets"] {
        assert!(
            entry(&manifest, name).is_some_and(|found| found.get("file").is_some()),
            "{name} has a file"
        );
    }
    for name in DOWNLOADS {
        assert_eq!(
            entry(&manifest, name)
                .and_then(|found| found.get("skipped"))
                .and_then(Value::as_str),
            Some("not-requested"),
            "{name}"
        );
    }
    Ok(())
}
