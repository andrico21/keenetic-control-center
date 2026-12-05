//! A capture taken with `kcc-capture --no-config-download` in the replay.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::{error::Error, net::SocketAddr, str::FromStr as _};
use std::path::Path;

use kcc_rci::{
    OutboundPolicy, RciBody, RciClient, RciClientOptions, RciPath, RouterUrl, auth::Credentials,
};
use kcc_testkit::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, capture::replay::Replay, model::Profile,
};
use secrecy::SecretString;
use serde_json::Value;
use tempfile::TempDir;

use super::{
    leaks::{CAPTURE, serve},
    no_downloads::{DOWNLOADS, manifest},
    tests::{TestResult, run_capture},
};

/// The name of an item the manifest records as refused by the router (`not-found`).
fn refused_item(scratch: &Path) -> Result<String, Box<dyn Error>> {
    let manifest = manifest(scratch)?;
    manifest
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|found| found.get("skipped").and_then(Value::as_str) == Some("not-found"))
        .and_then(|found| found.get("name").and_then(Value::as_str))
        .map(str::to_owned)
        .ok_or_else(|| "the router refused no item".into())
}

/// A capture taken with the flag loads in the replay.
///
/// The two downloads are reported as not requested (not as refused by the router), the other
/// items are served and the typed reads that need no configuration text keep working.
#[tokio::test(flavor = "multi_thread")]
async fn a_capture_without_the_downloads_loads_in_the_replay() -> TestResult {
    let (address, handle) = serve(FakeRouter::builder(Profile::default())).await?;
    let scratch = TempDir::new()?;
    let output = run_capture(
        address,
        scratch.path(),
        &["--no-config-download".to_owned()],
    )
    .await?;
    handle.shutdown().await?;
    assert!(output.status.success(), "{output:?}");
    let replay = Replay::load(&scratch.path().join("out").join(CAPTURE))?;
    for name in DOWNLOADS {
        assert!(replay.not_requested(name), "{name} is not requested");
    }
    assert!(
        !replay.not_requested("show-version"),
        "an item that was read"
    );
    let refused = refused_item(scratch.path())?;
    assert!(
        !replay.not_requested(&refused),
        "an item the router refused"
    );
    assert!(
        replay.running_config().is_none(),
        "no running configuration"
    );
    assert!(replay.startup_config().is_none(), "no saved configuration");
    let version = replay
        .json("show-version")
        .cloned()
        .ok_or("no show version")?;
    let (replayed, replay_handle) = replay
        .builder()?
        .build()?
        .serve(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await?;
    let client = RciClient::connect_with(
        RouterUrl::from_str(&format!("http://{replayed}"))?,
        Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        ),
        RciClientOptions::default().with_outbound(OutboundPolicy::default().with_loopback(true)),
    )
    .await?;
    let body = client
        .get(&RciPath::from_segments(["show", "version"])?, &())
        .await?;
    replay_handle.shutdown().await?;
    let RciBody::Json(answer) = body else {
        return Err("show version is not JSON".into());
    };
    assert_eq!(
        answer.value, version,
        "the replay serves the captured version"
    );
    Ok(())
}
