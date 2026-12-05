//! `kcc-capture --paths-file` against the fake router.
//!
//! The listed paths are read next to the fixed items, anonymized like them and recorded in
//! the manifest, a refused list reads nothing, and the live contract holds. Assertion
//! messages never carry a planted value.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;
use std::{fs, path::Path};

use axum::http::Method;
use kcc_rci::{RouterUrl, capabilities::RouterInfo};
use kcc_testkit::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, RequestRecord,
    capture::{connect, verify_serial},
    model::Profile,
};
use secrecy::SecretString;
use serde_json::{Value, json};
use tempfile::TempDir;

use super::{
    leaks::{CAPTURE, serve},
    tests::{NAME, SERIAL, TestResult, all_text, allowed, run_capture},
};

/// A planted dynamic-DNS domain, a learned name.
const DOMAIN: &str = "planted-dyn-41.example";

/// A planted password, built at run time.
fn secret() -> String {
    format!("PLANTED-{}-SECRET", 41_u8)
}

/// Writes `text` as the paths file below `scratch` and returns the two arguments naming it.
pub(super) fn paths_args(scratch: &Path, text: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let file = scratch.join("paths.txt");
    fs::write(&file, text)?;
    Ok(vec!["--paths-file".to_owned(), file.display().to_string()])
}

/// The manifest the run wrote.
fn manifest(scratch: &Path) -> Result<Value, Box<dyn Error>> {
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

/// Every value `value` holds under a member called `key`, at any depth.
fn members<'value>(value: &'value Value, key: &str) -> Vec<&'value Value> {
    let mut found = Vec::new();
    let mut pending = vec![value];
    while let Some(node) = pending.pop() {
        match node {
            Value::Object(object) => {
                found.extend(object.get(key));
                pending.extend(object.values());
            }
            Value::Array(array) => pending.extend(array),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    found
}

/// The requests of `log` as `METHOD path`.
pub(super) fn lines(log: &[RequestRecord]) -> Vec<String> {
    log.iter()
        .map(|record| format!("{} {}", record.method(), record.path()))
        .collect()
}

/// The requests every run sends before it reads an item: sign-in, the serial and the
/// router's identity, as a plain connection sends them.
pub(super) async fn session_start() -> Result<Vec<String>, Box<dyn Error>> {
    session_start_of(Profile::default(), SERIAL).await
}

/// The requests every run sends before it reads an item, to a fake router of `profile`
/// whose serial is `serial`.
pub(super) async fn session_start_of(
    profile: Profile,
    serial: &str,
) -> Result<Vec<String>, Box<dyn Error>> {
    let (address, handle) = serve(FakeRouter::builder(profile)).await?;
    let router = format!("http://{address}").parse::<RouterUrl>()?;
    let connection = connect(
        router.clone(),
        DEFAULT_LOGIN.to_owned(),
        SecretString::from(DEFAULT_PASSWORD.to_owned()),
        true,
    )
    .await?;
    drop(verify_serial(&connection.client, &[serial]).await?);
    drop(RouterInfo::detect(&connection.session, &router).await?);
    let log = lines(&handle.request_log());
    handle.shutdown().await?;
    Ok(log)
}

/// Listed paths are read as reads, anonymized, written next to the fixed items, and the
/// session is signed out at the end.
///
/// A planted domain and password in a `show rc` answer and a planted name in a `show`
/// answer never reach a written file, the domain is listed in `--identifiers-out` (mode
/// 0600) and the secret is not, and only the requests the capture may send reach the router.
#[tokio::test(flavor = "multi_thread")]
async fn listed_paths_are_read_anonymized_and_written_next_to_the_fixed_items() -> TestResult {
    let secret = secret();
    let builder = FakeRouter::builder(Profile::default())
        .show_fixture("ipv6/subnets", json!([{"name": NAME, "id": 1_u8}]))
        .rc_fixture(
            "/dyndns",
            json!({"profile": {"entry": {"domain": DOMAIN, "password": secret.clone()}}}),
        );
    let (address, handle) = serve(builder).await?;
    let scratch = TempDir::new()?;
    let identifiers = scratch.path().join("identifiers.txt");
    let mut extra = paths_args(
        scratch.path(),
        "# wave C\n\nshow rc dyndns\n  show   ipv6   subnets \n",
    )?;
    extra.extend([
        "--identifiers-out".to_owned(),
        identifiers.display().to_string(),
    ]);
    let output = run_capture(address, scratch.path(), &extra).await?;
    let log = handle.request_log();
    handle.shutdown().await?;
    assert!(output.status.success(), "{output:?}");
    let manifest = manifest(scratch.path())?;
    for name in ["show-rc-dyndns", "show-ipv6-subnets", "show-version"] {
        assert!(
            entry(&manifest, name).is_some_and(|found| found.get("file").is_some()),
            "{name} has a file"
        );
    }
    let directory = scratch.path().join("out").join(CAPTURE);
    let tree: Value =
        serde_json::from_str(&fs::read_to_string(directory.join("show-rc-dyndns.json"))?)?;
    assert_eq!(
        members(&tree, "password"),
        [&Value::from("<redacted>")],
        "the planted secret is replaced by the marker"
    );
    let written = all_text(&scratch.path().join("out"))?;
    for value in [DOMAIN, NAME, secret.as_str()] {
        assert!(
            !written.contains(&value.to_lowercase()),
            "a planted value survived"
        );
    }
    let listed = fs::read_to_string(&identifiers)?;
    assert!(
        listed.lines().any(|line| line == DOMAIN),
        "the domain is listed"
    );
    assert!(!listed.contains(&secret), "the secret is not listed");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(&identifiers)?.permissions().mode() & 0o777,
            0o600,
            "identifiers file mode"
        );
    }
    let refused: Vec<String> = log
        .iter()
        .filter(|record| !allowed(record))
        .map(|record| format!("{} {}", record.method(), record.path()))
        .collect();
    assert!(refused.is_empty(), "unexpected requests: {refused:?}");
    let last = log
        .last()
        .map(|record| (record.method().clone(), record.path().to_owned()));
    assert_eq!(
        last,
        Some((Method::DELETE, "/auth".to_owned())),
        "the session is signed out at the end"
    );
    Ok(())
}

/// A `show sc` path reads the startup configuration, not the running one.
///
/// A planted `show rc` answer for the same root is not what the file holds.
#[tokio::test(flavor = "multi_thread")]
async fn a_show_sc_path_reads_the_startup_configuration() -> TestResult {
    let builder = FakeRouter::builder(Profile::default())
        .rc_fixture("/mdns", json!({"reflector": {"marker-rc": true}}));
    let (address, handle) = serve(builder).await?;
    let scratch = TempDir::new()?;
    let extra = paths_args(scratch.path(), "show sc mdns\n")?;
    let output = run_capture(address, scratch.path(), &extra).await?;
    handle.shutdown().await?;
    assert!(output.status.success(), "{output:?}");
    let manifest = manifest(scratch.path())?;
    assert!(
        entry(&manifest, "show-sc-mdns").is_some_and(|found| found.get("file").is_some()),
        "the startup configuration answered"
    );
    let written = all_text(&scratch.path().join("out"))?;
    assert!(
        !written.contains("marker-rc"),
        "the running configuration was read"
    );
    Ok(())
}

/// A read the router refuses is recorded as skipped with its status class and never fails
/// the run.
///
/// The fake answers a `show rc` root its configuration lacks with the router's
/// `Core::Configurator` refusal and an unknown `show` resource with 404.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_the_router_refuses_is_recorded_as_skipped() -> TestResult {
    let (address, handle) = serve(FakeRouter::builder(Profile::default())).await?;
    let scratch = TempDir::new()?;
    let extra = paths_args(scratch.path(), "show rc cifs\nshow ntce status\n")?;
    let output = run_capture(address, scratch.path(), &extra).await?;
    handle.shutdown().await?;
    assert!(output.status.success(), "{output:?}");
    let manifest = manifest(scratch.path())?;
    let skipped = |name: &str| {
        entry(&manifest, name)
            .and_then(|found| found.get("skipped"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    assert!(
        skipped("show-rc-cifs").is_some_and(|reason| reason.contains("Core::Configurator")),
        "the router's refusal class"
    );
    assert_eq!(skipped("show-ntce-status").as_deref(), Some("not-found"));
    assert!(
        entry(&manifest, "show-version").is_some_and(|found| found.get("file").is_some()),
        "the fixed items are still read"
    );
    Ok(())
}

/// A `show mws log` path is a started read: the POST of the path starts it, the following
/// GET continues it in the same session, and both answers are written in order.
#[tokio::test(flavor = "multi_thread")]
async fn a_started_read_is_followed_through_its_continuation() -> TestResult {
    let builder = FakeRouter::builder(Profile::default()).continued_fixture(
        "show/mws/log",
        vec![
            json!({"continued": true, "message": ["first"]}),
            json!({"message": ["second"]}),
        ],
    );
    let (address, handle) = serve(builder).await?;
    let scratch = TempDir::new()?;
    let extra = paths_args(scratch.path(), "show mws log\n")?;
    let output = run_capture(address, scratch.path(), &extra).await?;
    let log = lines(&handle.request_log());
    handle.shutdown().await?;
    assert!(output.status.success(), "{output:?}");
    let answers: Value = serde_json::from_str(&fs::read_to_string(
        scratch
            .path()
            .join("out")
            .join(CAPTURE)
            .join("show-mws-log.json"),
    )?)?;
    let kinds: Vec<bool> = answers
        .as_array()
        .into_iter()
        .flatten()
        .map(|answer| answer.get("continued").is_some())
        .collect();
    assert_eq!(kinds, [true, false], "the answers in order");
    let started = log.iter().position(|line| line == "POST /rci/show/mws/log");
    let followed = log.iter().rposition(|line| line == "GET /rci/show/mws/log");
    assert!(
        matches!((started, followed), (Some(first), Some(last)) if first < last),
        "the POST starts it, a GET continues it: {log:?}"
    );
    Ok(())
}
