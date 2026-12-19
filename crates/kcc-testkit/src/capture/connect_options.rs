//! How a capture connection is made: its log identity, whether loopback is admitted and how
//! it signs in.

use core::time::Duration;

use kcc_rci::{
    RciError, RouterUrl, TlsMode,
    auth::Credentials,
    auth_options::Options,
    engine::{RciClient, RciClientOptions},
    session::{HttpTimeouts, Manager},
};

use super::{CAPTURE_LOG_ID, Connection, ITEM_BYTE_CAP};
use crate::outbound::lan_policy;

/// How [`connect_with`] reaches and signs in to a router.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ConnectOptions {
    /// The router profile id every log line of the connection carries.
    pub log_id: String,
    /// Whether loopback targets are admitted (the fake router).
    pub allow_loopback: bool,
    /// The sign-in policy of the request engine and of the detection session.
    pub auth: Options,
}

impl Default for ConnectOptions {
    #[inline]
    fn default() -> Self {
        Self {
            log_id: CAPTURE_LOG_ID.to_owned(),
            allow_loopback: false,
            auth: Options::default(),
        }
    }
}

/// Connects to `router` under [`lan_policy`](crate::outbound::lan_policy) (plus loopback when
/// `options` ask), signing in as `options.auth` says.
///
/// # Errors
///
/// Policy, validation or transport errors.
// NOT cancel-safe: cancellation can abandon synchronous DNS resolution, but sends no request.
#[inline]
pub async fn connect_with(
    router: RouterUrl,
    credentials: Credentials,
    options: ConnectOptions,
) -> Result<Connection, RciError> {
    let policy = lan_policy().with_loopback(options.allow_loopback);
    let mut engine = RciClientOptions::default()
        .with_outbound(policy.clone())
        .with_response_bytes(ITEM_BYTE_CAP)
        .with_log_id(options.log_id.clone());
    engine.auth = options.auth.clone();
    let client = RciClient::connect_with(router.clone(), credentials.clone(), engine).await?;
    let builder = policy
        .client_builder(&router, &TlsMode::Verify, HttpTimeouts::default())
        .await?;
    let session = Manager::with_options_and_client_builder(
        router.clone(),
        Some(credentials),
        options.auth,
        builder,
    )?
    .with_log_id(options.log_id);
    Ok(Connection {
        router,
        client,
        session,
        continuation_pause: Duration::from_secs(1),
    })
}
