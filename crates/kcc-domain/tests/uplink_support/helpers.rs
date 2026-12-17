//! Specs, probes and drivers shared by the Wi-Fi uplink suites.

use std::process;

use kcc_app::workflow::WorkflowError;
use kcc_config::config_text::{flatten, parse};
use kcc_domain::{
    ChangeOp,
    wifi::uplink::{
        self, Uplink,
        add::UplinkAddError,
        spec::{UplinkSecurity, UplinkSpec},
    },
};
use kcc_rci::ObjectName;
use kcc_testkit::RequestRecord;
use secrecy::SecretString;

use crate::support::{Fixture, TestResult};

/// The first station of the fake KN-1811.
pub(crate) const STATION: &str = "WifiMaster0/WifiStation0";

/// The second station.
pub(crate) const OTHER: &str = "WifiMaster1/WifiStation0";

/// The password a connection is planted with: built at run time, never a literal.
pub(crate) fn password() -> String {
    format!("planted-password-{}", process::id())
}

/// A WPA2 connection of `station` to `ssid-5`, with the planted password.
pub(crate) fn wpa2(station: &str) -> TestResult<UplinkSpec> {
    let name: ObjectName = station.parse()?;
    let mut spec = UplinkSpec::new(name, "ssid-5".to_owned(), UplinkSecurity::Wpa2);
    spec.password = Some(SecretString::from(password()));
    Ok(spec)
}

/// A connection of `station` with every optional line.
pub(crate) fn complete(station: &str) -> TestResult<UplinkSpec> {
    let mut spec = wpa2(station)?;
    spec.description = Some("provider-5".to_owned());
    Ok(spec)
}

/// The parser lines of each request that sent any, in order; a secret-bearing line is shown
/// as a placeholder.
pub(crate) fn requests(fixture: &Fixture) -> Vec<Vec<String>> {
    fixture
        .handle()
        .request_log()
        .iter()
        .map(|record| {
            record
                .commands()
                .map(|line| line.unwrap_or("<secret-bearing line>").to_owned())
                .collect::<Vec<_>>()
        })
        .filter(|lines| !lines.is_empty())
        .collect()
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

/// The stations the router lists.
pub(crate) async fn listed(fixture: &Fixture) -> TestResult<Vec<Uplink>> {
    Ok(uplink::read(fixture.context()).await?)
}

/// The station `id` as the router lists it.
pub(crate) async fn row(fixture: &Fixture, id: &str) -> TestResult<Uplink> {
    listed(fixture)
        .await?
        .into_iter()
        .find(|row| row.id == id)
        .ok_or_else(|| format!("no station {id}").into())
}

/// Connects `spec` on `fixture` with a fresh change set.
pub(crate) async fn connect(
    fixture: &Fixture,
    spec: &UplinkSpec,
) -> TestResult<Result<(), UplinkAddError>> {
    let mut changes = fixture.changes().await?;
    let outcome = uplink::apply_connect(&mut changes, fixture.context(), spec).await;
    drop(changes);
    Ok(outcome.map(drop))
}

/// Applies `plan`, a plan of the station `id`, on `fixture` with a fresh change set.
pub(crate) async fn apply(
    fixture: &Fixture,
    plan: &ChangeOp,
    id: &str,
) -> TestResult<Result<(), WorkflowError>> {
    let mut changes = fixture.changes().await?;
    let outcome = changes.apply_cli(uplink::change_request(plan, id)?).await;
    drop(changes);
    Ok(outcome.map(drop))
}
