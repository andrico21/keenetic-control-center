//! Somebody else acting on a router while a Wi-Fi network addition waits for its answer.
//!
//! The router is slow to answer, and the fake logs a request before it sleeps: a change made
//! when a request shows in the log lands before that request's effect, and the test needs no
//! sleep of its own.

use core::time::Duration;
use std::process;

use kcc_config::config_text::{flatten, parse};
use kcc_domain::wifi::{
    network_add::NetworkAddError,
    network_plan::apply_network_add,
    network_spec::{NetworkEncryption, NetworkSpec},
};
use kcc_rci::ObjectName;
use kcc_testkit::{FaultInjection, RequestRecord, model::Firmware};
use secrecy::SecretString;
use tokio::time::timeout;

use crate::support::{Fixture, TestResult};

/// How long a test waits for the request that lets somebody else act.
const WAIT: Duration = Duration::from_secs(20);

/// The latency of every router answer: somebody else's change lands while the request that
/// triggered it waits to be answered.
const LATENCY: Duration = Duration::from_millis(60);

/// The `nth` request of `method` to `path` that the router logs after the ones it has logged
/// already.
#[derive(Clone, Copy)]
pub(crate) struct Moment {
    /// The HTTP method.
    method: &'static str,
    /// The path.
    path: &'static str,
    /// Which of the later requests, from 1.
    nth: usize,
}

impl Moment {
    /// The `nth` request of `method` to `path`.
    pub(crate) const fn new(method: &'static str, path: &'static str, nth: usize) -> Self {
        Self { method, path, nth }
    }
}

/// The read of `show last-change`, which every conflict check, refresh and adoption makes.
pub(crate) const fn last_change(nth: usize) -> Moment {
    Moment::new("GET", "/rci/show/last-change", nth)
}

/// The spec of the network `network-5` the tests add, on `Bridge0`.
pub(crate) fn network_five() -> TestResult<NetworkSpec> {
    Ok(NetworkSpec::new(
        ObjectName::try_from("network-5".to_owned())?,
        "ssid-5".to_owned(),
        SecretString::from(format!("planted-password-{}", process::id())),
        ObjectName::try_from("Bridge0".to_owned())?,
        NetworkEncryption::Wpa3,
    ))
}

/// How many requests of `moment`'s kind the router has logged.
fn logged(fixture: &Fixture, moment: Moment) -> usize {
    fixture
        .handle()
        .request_log()
        .iter()
        .filter(|record| record.method().as_str() == moment.method && record.path() == moment.path)
        .count()
}

/// Every parser line the router received, in order.
pub(crate) fn lines_received(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(RequestRecord::commands)
        .map(|line| line.unwrap_or("<secret-bearing line>").to_owned())
        .collect()
}

/// Whether the router's running configuration holds a line that starts with `prefix`.
pub(crate) fn holds(fixture: &Fixture, prefix: &str) -> TestResult<bool> {
    let ast = parse(&fixture.handle().running_config_text())?;
    Ok(flatten(&ast)
        .iter()
        .any(|line| line.to_string().starts_with(prefix)))
}

/// Adds `network-5` while somebody else makes `lines` on the router at `moment`.
pub(crate) async fn add_while(
    fixture: &Fixture,
    moment: Moment,
    lines: &[&str],
) -> TestResult<Result<(), NetworkAddError>> {
    let mut changes = fixture.changes().await?;
    let handle = fixture.handle();
    let awaited = logged(fixture, moment).saturating_add(moment.nth);
    let spec = network_five()?;
    let meddling = async {
        timeout(
            WAIT,
            handle.wait_for_requests(moment.method, moment.path, awaited),
        )
        .await?;
        for line in lines {
            assert!(handle.configure(line), "{line}");
        }
        TestResult::Ok(())
    };
    let (outcome, meddled) = tokio::join!(
        apply_network_add(&mut changes, fixture.context(), &spec),
        meddling
    );
    drop(changes);
    meddled?;
    Ok(outcome.map(drop))
}

/// A router that is slow to answer and carries `faults`.
pub(crate) async fn slow_router(faults: FaultInjection) -> TestResult<Fixture> {
    Fixture::spawn_with_faults(Firmware::V5_1, faults.latency(LATENCY)).await
}
