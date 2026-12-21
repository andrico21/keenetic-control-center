//! A KN-1811 that reports KeeneticOS 5.2.2, with or without the keyword filter component, and
//! the helpers the keyword filter suites share.
//!
//! The fake router seeds the 4.3, 5.0 and 5.1 firmware lines; the 5.2 catalog is selected by
//! the router's own `show version`, which these routers answer with a 5.2.2 release.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test support is not rendered API documentation"
)]

use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
    vlan_ports,
};
use serde_json::{Value, json};

use crate::support::{Fixture, TestResult};

/// `show version` of a KN-1811 on 5.2.2 whose installed components are `components`.
fn version(components: &str) -> Value {
    json!({
        "title": "5.2.2", "release": "5.02.C.2.0-0", "model": "Keenetic Ultra",
        "device": "Ultra", "hw_id": "KN-1811", "hw_version": "10000000", "hw_type": "router",
        "arch": "aarch64", "sandbox": "stable", "vendor": "Keenetic",
        "manufacturer": "Keenetic Ltd.", "series": "KN", "region": "EA",
        "ndm": {"exact": "0-00000000", "cdate": "1 Jan 2026"},
        "ndw": {"components": components, "features": "wifi2ghz,wifi5ghz,wpa3"},
    })
}

/// The components of a router that offers the keyword filter.
const WITH_FILTER: &str = "base,keyword-filter,usb,storage";

/// A 5.2.2 router with the keyword filter component and the fake's own topology.
pub(crate) async fn with_filter(faults: FaultInjection) -> TestResult<Fixture> {
    spawn(WITH_FILTER, faults, false).await
}

/// A 5.2.2 router without the keyword filter component.
pub(crate) async fn without_filter() -> TestResult<Fixture> {
    spawn("base,usb,storage", FaultInjection::default(), false).await
}

/// A 5.2.2 router with the component whose ports sit behind VLANs and are keyed by number.
pub(crate) async fn behind_vlans() -> TestResult<Fixture> {
    spawn(WITH_FILTER, vlan_ports::faults(), true).await
}

/// Starts the router.
async fn spawn(components: &str, faults: FaultInjection, vlans: bool) -> TestResult<Fixture> {
    let mut builder = FakeRouter::builder(Profile::new(Model::Kn1811, Firmware::V5_1)?)
        .show_fixture("version", version(components));
    if vlans {
        builder = builder.show_fixture("interface", vlan_ports::listing());
    }
    Fixture::spawn_builder(builder.faults(faults), None).await
}

/// The lines of the keyword group `name` and a schedule, which the profile tests name.
pub(crate) fn seed_references(fixture: &Fixture) {
    for line in [
        "object-group fqdn-keyword words-1 include casino",
        "object-group fqdn-keyword words-2 include betting",
        "schedule night",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
}
