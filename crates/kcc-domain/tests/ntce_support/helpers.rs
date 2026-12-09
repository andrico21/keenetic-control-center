//! Helpers of the `ntce` suites: the lines a router received and holds, and the topology of a
//! real router.

#![expect(
    dead_code,
    clippy::missing_errors_doc,
    reason = "each integration crate uses only the helpers it needs"
)]

use kcc_config::config_text::{flatten, parse};
use kcc_testkit::{
    FakeRouter, FaultInjection, RequestRecord,
    model::{Firmware, Model, Profile},
    vlan_ports,
};
use serde_json::json;

use crate::support::{Fixture, TestResult};

/// Every parser line the router received, in order.
pub(crate) fn sent(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(RequestRecord::commands)
        .map(|line| line.unwrap_or("<secret-bearing line>").to_owned())
        .collect()
}

/// The lines of the running configuration that begin with `prefix`, each as its words joined,
/// in the order the router holds them.
pub(crate) fn held(fixture: &Fixture, prefix: &str) -> TestResult<Vec<String>> {
    let ast = parse(&fixture.handle().running_config_text())?;
    Ok(flatten(&ast)
        .iter()
        .map(ToString::to_string)
        .filter(|line| line.starts_with(prefix))
        .collect())
}

/// How many times the router was asked to list its `ntce` table `table` (`applications`,
/// `groups`).
pub(crate) fn table_reads(fixture: &Fixture, table: &str) -> usize {
    let path = format!("/rci/show/ntce/{table}");
    fixture
        .handle()
        .request_log()
        .iter()
        .filter(|record| record.path() == path)
        .count()
}

/// A KN-1811 on `firmware` whose ports sit behind VLANs and are keyed by number.
pub(crate) async fn behind_vlans(firmware: Firmware) -> TestResult<Fixture> {
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
        .show_fixture("interface", vlan_ports::listing())
        .faults(vlan_ports::faults());
    Fixture::spawn_builder(builder, None).await
}

/// The schedule the profile tests name, configured on `fixture`.
pub(crate) fn with_schedule(fixture: &Fixture, name: &str) -> bool {
    fixture.handle().configure(&format!("schedule {name}"))
}

/// The tables the router lists: the applications `app-1` to `app-<applications>` and the groups
/// `group-1` and `group-2`.
fn tables(applications: u32) -> [(&'static str, serde_json::Value); 2] {
    let row = |id: u32, short: String| json!({"id-num": id, "short": short, "long": "long-name"});
    [
        (
            "ntce/applications",
            json!({"application": (1..=applications).map(|id| row(id, format!("app-{id}"))).collect::<Vec<_>>()}),
        ),
        (
            "ntce/groups",
            json!({"group": (1..=2).map(|id| row(id, format!("group-{id}"))).collect::<Vec<_>>()}),
        ),
    ]
}

/// A KN-1811 on `firmware` that lists the tables above, carrying `faults`.
pub(crate) async fn listing(firmware: Firmware, faults: FaultInjection) -> TestResult<Fixture> {
    listing_applications(firmware, faults, 3).await
}

/// As [`listing`], with `applications` applications listed.
pub(crate) async fn listing_applications(
    firmware: Firmware,
    faults: FaultInjection,
    applications: u32,
) -> TestResult<Fixture> {
    let builder = tables(applications).into_iter().fold(
        FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?),
        |builder, (path, value)| builder.show_fixture(path, value),
    );
    Fixture::spawn_builder(builder.faults(faults), None).await
}

/// Configures each of `lines` on `fixture`.
pub(crate) fn seed(fixture: &Fixture, lines: &[&str]) {
    for line in lines {
        assert!(fixture.handle().configure(line), "{line}");
    }
}
