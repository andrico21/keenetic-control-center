#![expect(
    clippy::missing_errors_doc,
    reason = "test helpers are not rendered API documentation"
)]
//! The published entry `ent-1` an addition makes, and what the router holds of it.

use kcc_domain::keendns::access::{
    AccessMode, ProxyEntry,
    entry::{EntrySpec, UpstreamProtocol, UpstreamTarget},
    read_access,
};

use crate::support::{Fixture, TestResult};

/// The entry `ent-1` forwarding to a LAN host, with both options, asking for `mode`.
pub(crate) fn spec(mode: AccessMode) -> EntrySpec {
    let mut spec = EntrySpec::new(
        "ent-1".to_owned(),
        UpstreamTarget::new(UpstreamProtocol::Http, "192.0.2.40".to_owned(), 8_080),
    );
    spec.ssl_redirect = true;
    spec.ndns_domain = true;
    spec.mode = mode;
    spec
}

/// The configuration lines kcc sent.
pub(crate) fn sent(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(|record| record.commands().flatten().map(str::to_owned))
        .filter(|line| !line.starts_with("show "))
        .collect()
}

/// The entries the router lists now.
pub(crate) async fn listed(fixture: &Fixture) -> TestResult<Vec<ProxyEntry>> {
    Ok(read_access(fixture.context()).await?)
}
