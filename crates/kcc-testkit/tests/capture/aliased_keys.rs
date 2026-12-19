//! `kcc-capture` and the names that are also keys.
//!
//! A `show` answer keyed by a name that the whole configuration also names is delivered, the
//! name written as one alias; a name that is also a firmware key refuses the capture, except a
//! short generic name that is a word of the command language, which is delivered with the key
//! kept.
//! Planted names are built at run time; no message carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::error::Error;
use std::{fs, path::Path};

use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::{
    leaks::{CAPTURE, serve},
    paths::paths_args,
    tests::{TestResult, all_text, run_capture},
};

/// The keys of the object at `pointer` of the written file `name`.
fn keys(directory: &Path, name: &str, pointer: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let document: Value = serde_json::from_str(&fs::read_to_string(directory.join(name))?)?;
    Ok(document
        .pointer(pointer)
        .and_then(Value::as_object)
        .map_or_default(|object| object.keys().cloned().collect()))
}

/// A `show ip http proxy` answer keyed by the proxy names, and the same names in the
/// configuration (`show rc ip static` holds them), are written with one alias per name.
///
/// The run exits 0, the structure is kept and no name reaches a file; the names are listed in
/// `--identifiers-out`.
#[tokio::test(flavor = "multi_thread")]
async fn a_show_answer_keyed_by_a_name_of_the_configuration_is_delivered() -> TestResult {
    let names = [
        format!("planted-proxy-{}", 91_u8),
        format!("planted-proxy-{}", 92_u8),
    ];
    let entry = |host: &str| {
        json!({"fqdn": format!("{host}.example"), "proto": "http", "upstream": "192.0.2.10:3128",
            "host": "192.0.2.10", "allow": "any", "ndns": false})
    };
    let entries = json!({names[0].clone(): entry("one"), names[1].clone(): entry("two")});
    let builder = FakeRouter::builder(Profile::default())
        .show_fixture("ip/http/proxy", entries.clone())
        .faults(FaultInjection::default().rc_override("/ip/http/proxy", entries));
    let (address, handle) = serve(builder).await?;
    let scratch = TempDir::new()?;
    let identifiers = scratch.path().join("identifiers.txt");
    let mut extra = paths_args(scratch.path(), "show ip http proxy\n")?;
    extra.extend([
        "--identifiers-out".to_owned(),
        identifiers.display().to_string(),
    ]);
    let output = run_capture(address, scratch.path(), &extra).await?;
    handle.shutdown().await?;
    assert!(output.status.success(), "{output:?}");
    let directory = scratch.path().join("out").join(CAPTURE);
    let answer = keys(&directory, "show-ip-http-proxy.json", "")?;
    assert_eq!(
        answer,
        keys(&directory, "show-rc-ip-static.json", "/ip/http/proxy")?,
        "one alias per name, in both files"
    );
    assert!(
        answer.len() == 2 && answer.iter().all(|alias| alias.starts_with("host-")),
        "two names, two aliases"
    );
    let written = all_text(&scratch.path().join("out"))?;
    assert!(
        names.iter().all(|name| !written.contains(name.as_str())),
        "a proxy name reached a file"
    );
    let listed = fs::read_to_string(&identifiers)?;
    assert!(
        names
            .iter()
            .all(|name| listed.lines().any(|line| line == name)),
        "the names are listed"
    );
    Ok(())
}

/// Runs `kcc-capture` against a router that lists `name` under `pointer` and answers `show ip
/// http proxy` with `name` as a key.
///
/// The run exits 3 and leaves no capture, because the name is in the answer.
async fn refused(pointer: &str, name: &str) -> TestResult {
    let builder = FakeRouter::builder(Profile::default())
        .show_fixture("ip/http/proxy", json!({name: "up", "size": 1_u8}))
        .faults(FaultInjection::default().rc_override(pointer, json!({name: {"x": 1_u8}})));
    let (address, handle) = serve(builder).await?;
    let scratch = TempDir::new()?;
    let extra = paths_args(scratch.path(), "show ip http proxy\n")?;
    let output = run_capture(address, scratch.path(), &extra).await?;
    handle.shutdown().await?;
    assert_eq!(output.status.code(), Some(3_i32), "{output:?}");
    assert!(
        !scratch.path().join("out").join(CAPTURE).exists(),
        "the capture was kept"
    );
    Ok(())
}

/// A user called like a key that a `show` answer has is never written as an alias.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_named_like_a_firmware_key_refuses_the_capture() -> TestResult {
    refused("/user", "state").await
}

/// A known host called like a key that a `show` answer has is never written as an alias.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_named_like_a_firmware_key_refuses_the_capture() -> TestResult {
    refused("/known/host", "printer").await
}

/// A proxy called like a key that a `show` answer has is never written as an alias.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_named_like_a_firmware_key_refuses_the_capture() -> TestResult {
    refused("/ip/http/proxy", "enable").await
}

/// A schedule called like a key that a `show` answer has is never written as an alias.
#[tokio::test(flavor = "multi_thread")]
async fn a_schedule_named_like_a_firmware_key_refuses_the_capture() -> TestResult {
    refused("/schedule", "address").await
}

/// A proxy called like a short word of the command language is delivered: the key of the
/// `show` answer stays and the configuration's entry is an alias.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_named_like_a_short_command_word_is_delivered() -> TestResult {
    let name = "ssid";
    let builder = FakeRouter::builder(Profile::default())
        .show_fixture("ip/http/proxy", json!({name: "up", "size": 1_u8}))
        .faults(
            FaultInjection::default().rc_override("/ip/http/proxy", json!({name: {"x": 1_u8}})),
        );
    let (address, handle) = serve(builder).await?;
    let scratch = TempDir::new()?;
    let extra = paths_args(scratch.path(), "show ip http proxy\n")?;
    let output = run_capture(address, scratch.path(), &extra).await?;
    handle.shutdown().await?;
    assert!(output.status.success(), "{output:?}");
    let directory = scratch.path().join("out").join(CAPTURE);
    assert!(
        keys(&directory, "show-ip-http-proxy.json", "")?.contains(&name.to_owned()),
        "the key of the answer was renamed"
    );
    let entries = keys(&directory, "show-rc-ip-static.json", "/ip/http/proxy")?;
    assert!(
        entries.len() == 1 && entries.iter().all(|alias| alias.starts_with("host-")),
        "the configuration's entry is not an alias"
    );
    Ok(())
}

/// A host spelled like an alias this tool writes, that is also a key a `show` answer has, is
/// refused too: the self-check lists no name of that shape, so the anonymizer refuses it.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_spelled_like_an_alias_refuses_the_capture() -> TestResult {
    refused("/known/host", &format!("host-{}", 7_u8)).await
}
