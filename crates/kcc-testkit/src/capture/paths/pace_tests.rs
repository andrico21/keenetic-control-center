//! The pace of the path reads, measured on the tokio clock.
//!
//! The fake router is served on a Unix socket, so a paused clock cannot jump over a reply
//! that is written and not yet readable; no real time passes and no wall clock is read.
#![cfg(unix)]

use core::{error::Error, time::Duration};

use kcc_rci::{RciClient, RciClientOptions, RouterUrl, auth::Credentials};
use secrecy::SecretString;
use tokio::time::Instant;

use super::{ReadPath, read};
use crate::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter,
    capture::{Connection, Item, Request, complete::pace::MIN_GAP},
    model::Profile,
    outbound::{connect_manager, lan_policy},
};

/// Path reads follow each other at least half a second apart: N reads take at least
/// (N - 1) gaps of the tokio clock.
///
/// # Errors
///
/// Setup errors of the fake router or the connection.
///
/// # Panics
///
/// Panics when the reads are faster than the pace.
#[tokio::test(start_paused = true)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
async fn path_reads_keep_the_polite_pace() -> Result<(), Box<dyn Error>> {
    let (address, socket, handle) = FakeRouter::builder(Profile::default())
        .build()?
        .serve_local()?;
    let router = format!("http://{address}").parse::<RouterUrl>()?;
    let credentials = Credentials::new(
        DEFAULT_LOGIN.to_owned(),
        SecretString::from(DEFAULT_PASSWORD.to_owned()),
    );
    let policy = lan_policy()
        .with_loopback(true)
        .with_local_socket(address, socket);
    let options = RciClientOptions::default().with_outbound(policy.clone());
    let client = RciClient::connect_with(router.clone(), credentials.clone(), options).await?;
    let session = connect_manager(router.clone(), credentials, &policy).await?;
    let connection = Connection {
        router,
        client,
        session,
        continuation_pause: Duration::ZERO,
    };
    let items: Vec<Item> = [
        "show ntce status",
        "show ntce hosts",
        "show ntce summary",
        "show ntce rrd",
    ]
    .map(|text| {
        let path = ReadPath::new(text);
        Item::new(&path.name(), Request::Path(path))
    })
    .into();
    let started = Instant::now();
    let captured = read(&connection, &items).await?;
    let elapsed = started.elapsed();
    handle.shutdown().await?;
    assert_eq!(captured.len(), items.len(), "every read was recorded");
    let gaps = u32::try_from(items.len().saturating_sub(1))?;
    assert!(
        elapsed >= MIN_GAP.saturating_mul(gaps),
        "{} reads took less than {gaps} gaps of the tokio clock",
        items.len()
    );
    Ok(())
}
