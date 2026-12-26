//! An apply's recovery window passing, for the router and for kcc alike.
#![expect(
    clippy::missing_errors_doc,
    reason = "test support is not rendered API documentation; every error fails the test"
)]

use alloc::sync::Arc;
use core::time::Duration;

use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::Profile,
    time::{Clock, MockClock},
};
use tokio::time::{advance, pause, resume};

use crate::{
    setup,
    support::{outcome::TestResult, web::Fixture},
};

/// The fixture whose target `ultra` keeps time by the returned clock.
///
/// Its recovery timer can then be outlasted.
// NOT cancel-safe: fixture services may start before cancellation.
pub(crate) async fn with_router_clock(
    faults: FaultInjection,
) -> TestResult<(Fixture, Arc<MockClock>)> {
    let clock = Arc::new(MockClock::new());
    let concrete = Arc::clone(&clock);
    let router_clock: Arc<dyn Clock> = concrete;
    let target = FakeRouter::builder(Profile::default())
        .clock(router_clock)
        .faults(faults);
    Ok((setup::with_target("router", target).await?, clock))
}

/// Lets the default recovery interval pass, on the router's `clock` and on kcc's.
// NOT cancel-safe: dropped while paused, the runtime's time stays paused.
pub(crate) async fn outlast_window(clock: &MockClock) {
    let window = Duration::from_secs(15 * 60 + 2);
    clock.advance(window);
    pause();
    advance(window).await;
    resume();
}
