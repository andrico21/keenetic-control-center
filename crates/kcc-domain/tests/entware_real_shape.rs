//! Entware status on the answers a real router gives: `show version`, the continued
//! `components list` keyed by name, and a `show rc opkg` the router refuses with "not found"
//! when no `opkg` setting exists.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_domain::entware::{
    self,
    models::{ArchResolution, ComponentPresence, EntwareSettings, Possibility},
};
use kcc_testkit::{
    FakeRouter,
    model::{Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The real-shape `components list` fixture: the continued answers in order.
const LIST: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/components-list.json");

/// The real-shape `show version` fixture.
const VERSION: &str =
    include_str!("../../kcc-testkit/fixtures/KN-1811/real-5.1.10/show-version.json");

/// The router's answer to a `show rc` node it does not have.
fn not_found() -> Value {
    json!({"status": [{"status": "error", "code": "1179781", "ident": "Core::Configurator",
        "message": "not found: opkg"}]})
}

/// The list of the real-shape fixture and its `show version` with `components` as the
/// installed components.
fn real_shapes(components: &str) -> TestResult<(Value, Value)> {
    let answers: Value = serde_json::from_str(LIST)?;
    let list = answers
        .as_array()
        .and_then(|chunks| chunks.last())
        .cloned()
        .ok_or("the list fixture has no answer")?;
    let mut version: Value = serde_json::from_str(VERSION)?;
    let field = version
        .pointer_mut("/ndw/components")
        .ok_or("the version fixture has no ndw components")?;
    *field = json!(components);
    Ok((list, version))
}

/// Todo 19: on the real shapes the Entware status reads.
///
/// A component the list reports with an `installed` member is installed even when `show
/// version` does not name it, one that is only queued is available (never installed), the
/// refused `opkg` node gives the default settings, and one status asks for the list once.
#[tokio::test]
async fn the_status_reads_the_real_shapes() -> TestResult {
    for firmware in PROFILES {
        let (list, version) = real_shapes("base,storage,usb")?;
        let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
            .show_fixture("components/list", list)
            .show_fixture("version", version)
            .rc_fixture("/opkg", not_found());
        let fixture = Fixture::spawn_builder(builder, None).await?;

        let status = entware::read_status(fixture.context()).await?;

        assert_eq!(status.possible, Possibility::Possible);
        assert_eq!(status.arch, ArchResolution::Aarch64);
        assert_eq!(status.ext_component, ComponentPresence::Installed);
        assert_eq!(status.opkg_component, ComponentPresence::Available);
        assert_eq!(status.settings, EntwareSettings::default());
        let lists = fixture
            .handle()
            .request_log()
            .iter()
            .filter(|record| {
                record.method().as_str() == "POST" && record.path() == "/rci/components/list"
            })
            .count();
        assert_eq!(lists, 1);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 19: a router without `opkg` settings answers `show rc opkg` "not found"; that is
/// the default settings, not a failed read.
#[tokio::test]
async fn a_refused_opkg_node_reads_as_the_default_settings() -> TestResult {
    for firmware in PROFILES {
        let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
            .rc_fixture("/opkg", not_found());
        let fixture = Fixture::spawn_builder(builder, None).await?;

        let settings = entware::read_settings(fixture.context()).await?;

        assert_eq!(settings, EntwareSettings::default());
        fixture.shutdown().await?;
    }
    Ok(())
}
