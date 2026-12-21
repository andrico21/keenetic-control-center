//! The reads of the mesh settings, the transition log and the B7 extras against the capture.
//!
//! The replay serves the items of the fixed capture list; these reads were captured through
//! a paths file, so each test seeds what its read needs from the capture's own item.

use alloc::sync::Arc;
use core::{fmt::Display, net::SocketAddr};

use kcc_domain::{RouterCtx, components, mesh, nat};
use kcc_rci::{RciClient, RciClientOptions};
use kcc_testkit::{FakeRouterBuilder, capture::replay::Replay};
use serde_json::Value;

use crate::capture::{self, TestResult};

/// Runs `read` against the replayed capture after `tweak` seeded the builder from the
/// replay's items; skips without a capture directory.
///
/// # Errors
///
/// Replay setup errors, or the read's error, whose Display the message carries.
pub(crate) async fn decodes_with<T, E, F, B>(read: F, tweak: B) -> TestResult
where
    F: AsyncFnOnce(&RouterCtx) -> Result<T, E>,
    E: Display,
    B: FnOnce(&Replay, FakeRouterBuilder) -> FakeRouterBuilder,
{
    let Some(directory) = capture::directory()? else {
        return Ok(());
    };
    let replay = Replay::load(&directory)?;
    let catalog = capture::catalog(&replay).await?;
    let fake = tweak(&replay, replay.builder()?).build()?;
    let (address, handle) = fake.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
    let client = RciClient::connect_with(
        capture::origin(address)?,
        capture::credentials(),
        RciClientOptions::default().with_outbound(capture::loopback()),
    )
    .await?;
    let router = RouterCtx::new(Arc::new(client), catalog);
    let outcome = read(&router).await;
    handle.shutdown().await?;
    outcome
        .map(drop)
        .map_err(|error| format!("the captured answer did not decode: {error}").into())
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_mesh_settings() -> TestResult {
    decodes_with(
        async |router: &RouterCtx| mesh::settings::read_settings(router).await,
        |_replay, builder| builder,
    )
    .await
}

#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_components_auto_update() -> TestResult {
    decodes_with(
        async |router: &RouterCtx| components::auto_update::read(router).await,
        |_replay, builder| builder,
    )
    .await
}

/// The transition log is a continued exchange: the capture holds its answers in order.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_mesh_log() -> TestResult {
    decodes_with(
        async |router: &RouterCtx| {
            mesh::log::read_log(router, mesh::log::DEFAULT_LINES)
                .await
                .map(|log| log.entries)
        },
        |replay, builder| match replay.json("show-mws-log").and_then(Value::as_array) {
            Some(answers) => builder.continued_fixture("show/mws/log", answers.clone()),
            None => builder,
        },
    )
    .await
}

/// The IPv6 connection tracking table was captured through a paths file: the test serves the
/// capture's own item as the answer of `show ipv6 conntrack`.
#[tokio::test]
#[ignore = "needs KCC_LIVE_CAPTURE_DIR"]
async fn live_conntrack_ipv6() -> TestResult {
    decodes_with(
        async |router: &RouterCtx| {
            let page = nat::conntrack::read_page(router, nat::conntrack::Family::Ipv6, 0)
                .await
                .map_err(|error| error.to_string())?;
            if page.total == 0 || page.unread != 0 {
                return Err(format!(
                    "{} readable and {} unreadable lines",
                    page.total, page.unread
                ));
            }
            Ok(page)
        },
        |replay, builder| match replay.json("show-ipv6-conntrack") {
            Some(table) => builder.show_fixture("ipv6/conntrack", table.clone()),
            None => builder,
        },
    )
    .await
}
