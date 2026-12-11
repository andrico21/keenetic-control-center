//! Helpers of the `nvox` suites: the lines a router received and holds, and routers that already
//! have a SIP line, a phone port and a handset.

#![expect(
    clippy::missing_errors_doc,
    reason = "test helpers propagate the fixture's errors"
)]

use std::process;

use kcc_app::workflow::ChangeSet;
use kcc_config::config_text::{flatten, parse};
use kcc_domain::{ChangeOp, nvox};
use kcc_testkit::{FaultInjection, RequestRecord, model::Firmware};

use crate::support::{Fixture, TestResult};

/// The lines of a router that has two SIP lines, a phone port and a handset.
pub(crate) const SEED: &[&str] = &[
    "nvox sip line-1 name name-1",
    "nvox sip line-1 login user-1",
    "nvox sip line-1 domain sip-1.example.invalid",
    "nvox sip line-2 login user-2",
    "nvox sip line-2 domain sip-2.example.invalid",
    "nvox fxs port 1 impedance 600",
    "nvox dect handset 0000000001 name name-1",
];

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

/// The lines of the running configuration that begin with `prefix`, each as its words joined, in
/// the order the router holds them.
pub(crate) fn held(fixture: &Fixture, prefix: &str) -> TestResult<Vec<String>> {
    let ast = parse(&fixture.handle().running_config_text())?;
    Ok(flatten(&ast)
        .iter()
        .map(ToString::to_string)
        .filter(|line| line.starts_with(prefix))
        .collect())
}

/// Configures each of `lines` on `fixture`.
pub(crate) fn seed(fixture: &Fixture, lines: &[&str]) {
    for line in lines {
        assert!(fixture.handle().configure(line), "{line}");
    }
}

/// A router on `firmware` that carries `faults` and already has the [`SEED`] lines.
pub(crate) async fn seeded(firmware: Firmware, faults: FaultInjection) -> TestResult<Fixture> {
    let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
    seed(&fixture, SEED);
    Ok(fixture)
}

/// A password built at run time, so no literal credential is in the source.
pub(crate) fn password(tag: u32) -> String {
    format!("pw-{}-{tag}", process::id())
}

/// Applies `plan` through `changes` and drops the result.
pub(crate) async fn run(changes: &mut ChangeSet, plan: &ChangeOp) -> TestResult {
    drop(nvox::apply(changes, plan).await?);
    Ok(())
}
