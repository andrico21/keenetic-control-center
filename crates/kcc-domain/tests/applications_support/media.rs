//! The routers that have the applications the KN-1811 lacks.

#![expect(
    clippy::missing_errors_doc,
    reason = "test helpers are not rendered API documentation"
)]

use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
};

use crate::support::{Fixture, TestResult};

/// The two firmware lines a KN-3810 runs, whose catalog has DLNA, the torrent client and `udpxy`
/// (the KN-1811's was probed without them).
pub(crate) const MEDIA_PROFILES: [Firmware; 2] = [Firmware::V4_3, Firmware::V5_1];

/// A KN-3810 on `firmware` carrying `faults`.
pub(crate) async fn media_router(
    firmware: Firmware,
    faults: FaultInjection,
) -> TestResult<Fixture> {
    let builder = FakeRouter::builder(Profile::new(Model::Kn3810, firmware)?).faults(faults);
    Fixture::spawn_builder(builder, None).await
}
