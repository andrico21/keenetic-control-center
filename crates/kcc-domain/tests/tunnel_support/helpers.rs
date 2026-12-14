//! Specs, probes and drivers shared by the tunnel connection suites.

use std::process;

use kcc_config::config_text::{flatten, parse};
use kcc_domain::vpn_clients::tunnel::{self, TunnelKind, add::TunnelAddError, spec::TunnelSpec};
use kcc_testkit::RequestRecord;
use secrecy::SecretString;

use crate::support::{Fixture, TestResult};

/// A marker that no router or kcc text carries unless it was planted.
pub(crate) fn marker(kind: &str) -> String {
    format!("planted-{kind}-{}", process::id())
}

/// The host name a PPP connection's server is planted as.
pub(crate) fn server() -> String {
    format!("planted-server-{}.example.test", process::id())
}

/// The far end an IP tunnel is planted as: an address of the documentation range.
pub(crate) fn far_end() -> String {
    "198.51.100.77".to_owned()
}

/// The password a PPP connection is planted with.
pub(crate) fn password() -> String {
    marker("password")
}

/// A PPTP connection `id` to the planted server, with a login and the planted password.
pub(crate) fn pptp(id: &str) -> TunnelSpec {
    let mut spec = TunnelSpec::new(
        TunnelKind::Pptp,
        id.to_owned(),
        SecretString::from(server()),
    );
    spec.login = Some("user-5".to_owned());
    spec.password = Some(SecretString::from(password()));
    spec
}

/// A GRE tunnel `id` to the planted far end, from `192.0.2.5`.
pub(crate) fn gre(id: &str) -> TunnelSpec {
    let mut spec = TunnelSpec::new(
        TunnelKind::Gre,
        id.to_owned(),
        SecretString::from(far_end()),
    );
    spec.source = Some("192.0.2.5".to_owned());
    spec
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

/// The ids of the connections the router lists.
pub(crate) async fn listed(fixture: &Fixture) -> TestResult<Vec<String>> {
    Ok(tunnel::read(fixture.context())
        .await?
        .into_iter()
        .map(|row| row.id)
        .collect())
}

/// Adds `spec` on `fixture` with a fresh change set.
pub(crate) async fn add(
    fixture: &Fixture,
    spec: &TunnelSpec,
) -> TestResult<Result<(), TunnelAddError>> {
    let mut changes = fixture.changes().await?;
    let outcome = tunnel::apply_add(&mut changes, fixture.context(), spec).await;
    drop(changes);
    Ok(outcome.map(drop))
}
