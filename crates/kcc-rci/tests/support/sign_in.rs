//! A sign-in manager against the auth fixture, reporting every login scheme, and the fixture in a
//! chosen ndw4 offer shape.

extern crate alloc;

use alloc::sync::Arc;
use core::{error::Error, net::SocketAddr, time::Duration};
use std::sync::{Mutex, PoisonError};

use kcc_rci::{
    OutboundPolicy,
    auth::Credentials,
    auth_options::{Mode, Options},
    observe::{LoginScheme, RciObserver, RequestOutcome},
    session::Manager,
};
use kcc_testkit::{
    auth_fixture::{self, Counts, Ndw4Header, Options as Fixture},
    log_capture::Captured,
    outbound::connect_manager_with_options,
};
use secrecy::SecretString;

/// A running fixture: its address, handle and traffic counters.
pub(crate) type Spawned =
    Result<(SocketAddr, kcc_testkit::Handle, Arc<Counts>), Box<dyn Error + Send + Sync>>;

/// The log identity of the manager under test.
pub(crate) const LOG_ID: &str = "router-52";

/// The scheme of every login exchange the manager reported.
#[derive(Debug, Default)]
pub(crate) struct Schemes(Mutex<Vec<Option<LoginScheme>>>);

impl RciObserver for Schemes {
    fn request(&self, _outcome: RequestOutcome, _elapsed: Duration) {}

    fn authentication(&self, scheme: Option<LoginScheme>, _success: bool) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(scheme);
    }
}

impl Schemes {
    /// The schemes reported so far.
    pub(crate) fn seen(&self) -> Vec<Option<LoginScheme>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// A manager for the fixture at `address` that signs in with `mode`, reporting to `schemes`.
pub(crate) async fn manager(
    address: SocketAddr,
    mode: Mode,
    schemes: &Arc<Schemes>,
) -> Result<Manager, Box<dyn Error + Send + Sync>> {
    let mut options = Options::default();
    options.mode = mode;
    let shared: Arc<Schemes> = Arc::clone(schemes);
    let observer: Arc<dyn RciObserver> = shared;
    let credentials = Credentials::new("admin".to_owned(), SecretString::from("admin".to_owned()));
    Ok(connect_manager_with_options(
        (
            format!("http://{address}").parse()?,
            &OutboundPolicy::default().with_loopback(true),
        ),
        Some(credentials),
        options,
    )
    .await?
    .with_observer(Some(observer))
    .with_log_id(LOG_ID.to_owned()))
}

/// The log lines that say an ndw4 offer was passed over for ndw2.
pub(crate) fn passed_over(logs: &Captured) -> Vec<String> {
    logs.lines_at("WARN")
        .into_iter()
        .filter(|line| line.contains("scheme=x-ndw4-interactive"))
        .collect()
}

/// A fixture advertising its ndw4 offer in `shape`, with the faults `configure` sets.
pub(crate) async fn fixture(shape: Ndw4Header, configure: impl FnOnce(&mut Fixture)) -> Spawned {
    let mut options = Fixture::default();
    options.ndw4_header = shape;
    configure(&mut options);
    Ok(auth_fixture::spawn(options).await?)
}
