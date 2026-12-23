//! The router and the planner calls the on-demand connection tests share.

use std::process;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    ChangeOp,
    wan::{self, on_demand},
};
use kcc_rci::ObjectName;
use kcc_testkit::{FaultInjection, RequestRecord, model::Firmware};

use crate::support::{Fixture, TestResult};

/// A router of `firmware` whose `connections` are Internet connections: each has a priority
/// and the stored password a set-up PPPoE connection has.
pub(super) async fn with_connections(
    firmware: Firmware,
    faults: FaultInjection,
    connections: &[&str],
) -> TestResult<Fixture> {
    let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
    prepare(&fixture, connections);
    Ok(fixture)
}

/// Gives each of `connections` the password and priority lines of an Internet connection.
pub(super) fn prepare(fixture: &Fixture, connections: &[&str]) {
    for (place, name) in connections.iter().enumerate() {
        let password = format!(
            "interface {name} authentication password planted-password-{}",
            process::id()
        );
        let priority = format!(
            "interface {name} ip global {}",
            700_usize.saturating_sub(place)
        );
        assert!(fixture.handle().configure(&password), "{name}");
        assert!(fixture.handle().configure(&priority), "{name}");
    }
}

/// Sends the planned `operation` for `name`.
pub(super) async fn send(
    fixture: &Fixture,
    name: &str,
    operation: ChangeOp,
) -> TestResult<Result<(), WorkflowError>> {
    let object = ObjectName::try_from(name.to_owned())?;
    let mut changes = fixture.changes().await?;
    let outcome = changes
        .apply_cli(wan::change_request(&object, &operation)?)
        .await;
    drop(changes);
    Ok(outcome.map(drop))
}

/// Switches the connection type of `name` through the planner.
pub(super) async fn switch(
    fixture: &Fixture,
    name: &str,
    on: bool,
) -> TestResult<Result<(), WorkflowError>> {
    let operation = on_demand::plan_enabled(fixture.context(), name, on).await?;
    send(fixture, name, operation).await
}

/// Sets or resets the timeout of `name` through the planner.
pub(super) async fn time(
    fixture: &Fixture,
    name: &str,
    seconds: Option<i64>,
) -> TestResult<Result<(), WorkflowError>> {
    let operation = on_demand::plan_timeout(fixture.context(), name, seconds).await?;
    send(fixture, name, operation).await
}

/// How many parser lines the router has received.
pub(super) fn lines_received(fixture: &Fixture) -> usize {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(RequestRecord::commands)
        .count()
}

/// The rows as `(id, on demand, timeout)` for the connections the test made.
pub(super) fn rows(
    found: &[on_demand::ConnectionType],
    names: &[&str],
) -> Vec<(String, bool, Option<u32>)> {
    found
        .iter()
        .filter(|row| names.contains(&row.id.as_str()))
        .map(|row| (row.id.clone(), row.on_demand, row.timeout))
        .collect()
}
