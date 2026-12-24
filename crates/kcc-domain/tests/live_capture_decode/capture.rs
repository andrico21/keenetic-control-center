//! A capture directory loaded into memory and replayed through a fake router.

use alloc::sync::Arc;
use core::{error::Error, net::SocketAddr, str::FromStr as _};
use std::{env, path::PathBuf};

use kcc_catalog::Catalog;
use kcc_domain::RouterCtx;
use kcc_rci::{
    OutboundPolicy, RciClient, RciClientOptions, RouterUrl, auth::Credentials,
    capabilities::RouterInfo,
};
use kcc_testkit::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, Handle,
    capture::replay::Replay,
    model::{Firmware, Model, Profile},
    outbound::connect_manager,
};
use secrecy::SecretString;
use serde_json::Value;

/// Integration-test result.
pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// The variable naming the capture directory (an absolute path: cargo runs integration
/// tests from the crate directory).
pub(crate) const CAPTURE_DIR: &str = "KCC_LIVE_CAPTURE_DIR";

/// Prints this suite's tracing events in the test output (once per process).
fn init_logging() {
    drop(tracing_subscriber::fmt().with_test_writer().try_init());
}

/// The capture directory, or `None` after logging `live-skip:no-capture-dir`.
///
/// # Errors
///
/// A relative path.
pub(crate) fn directory() -> TestResult<Option<PathBuf>> {
    init_logging();
    let Some(raw) = env::var_os(CAPTURE_DIR) else {
        tracing::info!("live-skip:no-capture-dir");
        return Ok(None);
    };
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(format!("{CAPTURE_DIR} must be an absolute path").into());
    }
    Ok(Some(path))
}

/// Whether the capture was taken without the configuration downloads
/// (`kcc-capture --no-config-download`), with the skip logged.
///
/// The running configuration text is then absent by request: a read of it sees nothing.
pub(crate) fn text_absent(replay: &Replay) -> bool {
    let absent = replay.not_requested("running-config");
    if absent {
        tracing::info!("live-skip:running-config-not-requested");
    }
    absent
}

/// Serves `replay` through the replaying fake and connects a domain context to it.
///
/// The catalog comes from a KN-1811 fake that reports only the capture's firmware, so router
/// detection never depends on the captured shapes under test.
///
/// # Errors
///
/// Fixture, bind, connection or detection errors.
pub(crate) async fn spawn(replay: &Replay) -> TestResult<(RouterCtx, Handle)> {
    spawn_shown(replay, &[]).await
}

/// As [`spawn`], and serves the `show` reads a paths file captured.
///
/// The replay serves only the fixed items by itself; each `(item, path)` is the capture item
/// `item` served as the `show` answer at `path`.
///
/// # Errors
///
/// As [`spawn`], and an item the capture does not hold.
pub(crate) async fn spawn_shown(
    replay: &Replay,
    shown: &[(&str, &str)],
) -> TestResult<(RouterCtx, Handle)> {
    let catalog = catalog(replay).await?;
    let mut builder = replay.builder()?;
    for (item, path) in shown {
        let answer = replay
            .json(item)
            .ok_or_else(|| format!("the capture holds no {item}"))?;
        builder = builder.show_fixture(*path, answer.clone());
    }
    let fake = builder.build()?;
    let (address, handle) = fake.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let client = RciClient::connect_with(
        origin(address)?,
        credentials(),
        RciClientOptions::default().with_outbound(loopback()),
    )
    .await?;
    Ok((RouterCtx::new(Arc::new(client), catalog), handle))
}

/// The catalog kcc selects for a fake that reports the capture's own firmware.
///
/// The fake takes the capture's `show-version` `title` and `release`, so a 5.2 capture gets the
/// 5.2 catalog; a capture without a readable version gets the plain 5.1 fake.
pub(crate) async fn catalog(replay: &Replay) -> TestResult<Catalog> {
    let mut builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?);
    let text = |field: &str| {
        replay
            .json("show-version")
            .and_then(|version| version.get(field))
            .and_then(Value::as_str)
    };
    if let (Some(title), Some(release)) = (text("title"), text("release")) {
        builder = builder.firmware(title, release);
    }
    let plain = builder.build()?;
    let (address, handle) = plain.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let router = origin(address)?;
    let manager = connect_manager(router.clone(), credentials(), &loopback()).await?;
    let info = RouterInfo::detect(&manager, &router).await?;
    handle.shutdown().await?;
    Ok(Catalog::for_router(&info)?)
}

/// The fake's origin.
pub(crate) fn origin(address: SocketAddr) -> TestResult<RouterUrl> {
    Ok(RouterUrl::from_str(&format!("http://{address}"))?)
}

/// The fake's default account.
pub(crate) fn credentials() -> Credentials {
    Credentials::new(
        DEFAULT_LOGIN.to_owned(),
        SecretString::from(DEFAULT_PASSWORD.to_owned()),
    )
}

/// An outbound policy that admits the loopback fake.
pub(crate) fn loopback() -> OutboundPolicy {
    OutboundPolicy::default().with_loopback(true)
}
