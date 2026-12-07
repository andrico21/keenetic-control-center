//! Shared helpers of the access-list suites.

use kcc_config::config_text::{flatten, parse};
use kcc_domain::wifi::acl::AclAddress;
use kcc_rci::ObjectName;
use kcc_testkit::RequestRecord;

use crate::support::{Fixture, TestResult};

/// The access point `WifiMaster0/AccessPoint0`, which the segment `Bridge0` includes.
pub(crate) const MANAGED: &str = "WifiMaster0/AccessPoint0";

/// The access point `WifiMaster1/AccessPoint0`, which no segment includes.
pub(crate) const OTHER: &str = "WifiMaster1/AccessPoint0";

/// The canonical text of the client address `02:00:00:00:00:<last>`.
pub(crate) fn text(last: u8) -> String {
    format!("02:00:00:00:00:{last:02x}")
}

/// A client address.
pub(crate) fn address(last: u8) -> TestResult<AclAddress> {
    AclAddress::parse(&text(last)).ok_or_else(|| "not a client address".into())
}

/// The interface `text`.
pub(crate) fn interface(text: &str) -> TestResult<ObjectName> {
    Ok(ObjectName::try_from(text.to_owned())?)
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

/// The lines of the router's running configuration.
pub(crate) fn running(fixture: &Fixture) -> TestResult<Vec<String>> {
    let ast = parse(&fixture.handle().running_config_text())?;
    Ok(flatten(&ast).iter().map(ToString::to_string).collect())
}

/// Whether the running configuration holds exactly the line `line`.
pub(crate) fn holds(fixture: &Fixture, line: &str) -> TestResult<bool> {
    Ok(running(fixture)?.iter().any(|found| found == line))
}

/// Configures the lines on the router as test setup.
pub(crate) fn configure(fixture: &Fixture, lines: &[String]) {
    for line in lines {
        assert!(fixture.handle().configure(line), "{line}");
    }
}
