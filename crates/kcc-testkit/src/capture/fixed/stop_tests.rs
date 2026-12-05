//! The fixed read stops at the first failure that is not the router refusing one read, and
//! [`super::super::read_all`] ends with that failure.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::{error::Error, net::SocketAddr};

use kcc_rci::{RciError, RouterUrl};
use secrecy::SecretString;

use super::read_fixed;
use crate::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, FaultInjection, Handle,
    capture::{Connection, connect, downloads::Downloads, items, read_all},
    model::Profile,
};

/// Requests the router answers before it fails every later one with a server error.
const ANSWERED: u64 = 4;

/// A connection to a fake router that fails with HTTP 500 after [`ANSWERED`] requests.
///
/// # Errors
///
/// Bind, address or connection errors.
async fn failing_router() -> Result<(Connection, Handle), Box<dyn Error>> {
    let faults = FaultInjection::default().fail_after_requests(ANSWERED);
    let (address, handle) = FakeRouter::builder(Profile::default())
        .faults(faults)
        .build()?
        .serve(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await?;
    let router = format!("http://{address}").parse::<RouterUrl>()?;
    let connection = connect(
        router,
        DEFAULT_LOGIN.to_owned(),
        SecretString::from(DEFAULT_PASSWORD.to_owned()),
        true,
    )
    .await?;
    Ok((connection, handle))
}

/// A server error ends the read: the failing item and its error come back in `stopped`, no
/// later item is read, and the read items hold no failure.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_error_ends_the_read_and_is_returned() -> Result<(), Box<dyn Error>> {
    let (connection, handle) = failing_router().await?;
    let reading = read_fixed(&connection, Downloads::Fetch).await;
    handle.shutdown().await?;
    assert!(
        matches!(reading.stopped, Some((_, RciError::Http { status: _ }))),
        "the read stopped at a server error"
    );
    assert!(
        reading.captured.len() < items().len(),
        "the read went on after the failure"
    );
    assert!(
        reading.captured.iter().all(|(_, result)| result.is_ok()),
        "a failure is only ever the stop"
    );
    Ok(())
}

/// `read_all` keeps the failure that stopped the read as its last entry, so a caller that
/// looks for failed items still sees it.
#[tokio::test(flavor = "multi_thread")]
async fn read_all_ends_with_the_failure_that_stopped_the_read() -> Result<(), Box<dyn Error>> {
    let (connection, handle) = failing_router().await?;
    let captured = read_all(&connection).await;
    handle.shutdown().await?;
    assert!(
        matches!(
            captured.last(),
            Some((_, Err(RciError::Http { status: _ })))
        ),
        "the last entry is the failure"
    );
    assert_eq!(
        captured
            .iter()
            .filter(|(_, result)| result.is_err())
            .count(),
        1,
        "exactly one failure"
    );
    assert!(captured.len() < items().len(), "the read went on");
    Ok(())
}
