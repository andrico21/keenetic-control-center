//! A KN-1811 reporting KeeneticOS 5.2, the first line whose catalog has the commands.

use kcc_testkit::{
    FakeRouter, FakeRouterBuilder,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, TestResult};

/// The `show version` answer of a KN-1811 on KeeneticOS 5.2.
pub(crate) fn version() -> Value {
    json!({
        "title": "5.2.2", "release": "5.02.C.2.0-1", "model": "Keenetic Ultra", "device": "Ultra",
        "hw_id": "KN-1811", "hw_version": "10000000", "hw_type": "router",
        "sandbox": "stable", "vendor": "Keenetic", "manufacturer": "Keenetic Ltd.",
        "series": "KN", "region": "EA",
        "ndm": {"exact": "0-00000000", "cdate": "1 Jan 2026"},
        "ndw": {"components": "base", "features": "wifi2ghz"}
    })
}

/// A KN-1811 builder reporting 5.2.
///
/// # Errors
///
/// Fails when the profile is not one the fake router has.
pub(crate) fn builder() -> TestResult<FakeRouterBuilder> {
    Ok(
        FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
            .show_fixture("version", version()),
    )
}

/// A running KN-1811 reporting 5.2.
///
/// # Errors
///
/// Fails when the router cannot be built or started.
pub(crate) async fn spawn() -> TestResult<Fixture> {
    Fixture::spawn_builder(builder()?, None).await
}
