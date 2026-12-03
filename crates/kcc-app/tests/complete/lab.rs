//! The router, client, catalog and clock the completion suites share.

extern crate alloc;

use alloc::sync::Arc;
use core::{
    error::Error,
    str::FromStr as _,
    sync::atomic::{AtomicU64, Ordering},
};

use kcc_app::{
    accounts::Clock,
    complete::{Completer, Limits, Target},
};
use kcc_catalog::Catalog;
use kcc_rci::{
    RciError, RouterUrl,
    auth::Credentials,
    engine::{RciClient, RciClientOptions},
    outbound::OutboundPolicy,
    version::FirmwareVersion,
};
use kcc_testkit::{
    DEFAULT_LOGIN, DEFAULT_PASSWORD, FakeRouter, FaultInjection, Handle, model::Profile,
};
use secrecy::SecretString;

/// What every test returns.
pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// A clock the test moves by hand.
#[derive(Debug, Default)]
pub(crate) struct Tick(AtomicU64);

impl Tick {
    /// Moves the clock on by `seconds`.
    pub(crate) fn advance(&self, seconds: u64) {
        let _before = self.0.fetch_add(seconds, Ordering::SeqCst);
    }
}

impl Clock for Tick {
    fn unix_seconds(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// A router, its client and the catalog of its firmware line.
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the suites read the router, the client and the catalog the lab built"
)]
pub(crate) struct Lab {
    /// The fake router.
    pub(crate) handle: Handle,
    /// A client of it.
    pub(crate) client: RciClient,
    /// The catalog of the 5.1 line.
    pub(crate) catalog: Catalog,
}

impl Lab {
    /// A fake KN-1811 with `faults`.
    pub(crate) async fn new(faults: FaultInjection) -> TestResult<Self> {
        let (address, handle) = FakeRouter::builder(Profile::default())
            .faults(faults)
            .build()?
            .serve(([127, 0, 0, 1], 0).into())
            .await?;
        let router = RouterUrl::from_str(&format!("http://{address}"))
            .map_err(|_error| RciError::Validation)?;
        let credentials = Credentials::new(
            DEFAULT_LOGIN.to_owned(),
            SecretString::from(DEFAULT_PASSWORD.to_owned()),
        );
        let options = RciClientOptions::default()
            .with_outbound(OutboundPolicy::default().with_loopback(true));
        Ok(Self {
            handle,
            client: RciClient::connect_with(router, credentials, options).await?,
            catalog: catalog("5.1.3")?,
        })
    }

    /// The router as the router `home`.
    pub(crate) const fn target(&self) -> Target<'_> {
        Target::new("home", &self.client, &self.catalog)
    }

    /// Every `help` prefix the router saw, in order.
    pub(crate) fn helps(&self) -> Vec<String> {
        self.handle
            .request_log()
            .iter()
            .flat_map(|record| {
                record
                    .help_prefixes()
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// How many parser lines the router executed.
    pub(crate) fn executed(&self) -> usize {
        self.handle
            .request_log()
            .iter()
            .map(|record| record.commands().count())
            .sum()
    }
}

/// The KN-1811 catalog of the firmware named by `title`.
pub(crate) fn catalog(title: &str) -> TestResult<Catalog> {
    Ok(Catalog::for_firmware_and_model(
        FirmwareVersion::from_str(title).map_err(|_error| RciError::Validation)?,
        Some("KN-1811"),
    )?)
}

/// A completer on the hand-moved `tick` within `limits`.
pub(crate) fn counting_on(tick: &Arc<Tick>, limits: Limits) -> Completer {
    let clock: Arc<dyn Clock> = Arc::<Tick>::clone(tick);
    Completer::new(clock, limits)
}
