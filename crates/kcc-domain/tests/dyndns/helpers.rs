//! Shared helpers of the dynamic DNS suites.

use kcc_config::config_text::{flatten, parse};
use kcc_domain::dyndns::{
    create::ProfileSpec,
    setting::Setting,
    values::{AccountName, DomainName, ProfileName},
};
use kcc_testkit::RequestRecord;

use crate::support::{Fixture, TestResult};

/// The profile name `text`.
pub(crate) fn name(text: &str) -> TestResult<ProfileName> {
    ProfileName::parse(text).ok_or_else(|| format!("not a profile name: {text}").into())
}

/// A profile `text` at the service `service` for `domain`, with an account.
pub(crate) fn spec(text: &str, service: &str, domain: &str) -> TestResult<ProfileSpec> {
    Ok(ProfileSpec::new(
        name(text)?,
        service.to_owned(),
        DomainName::parse(domain).ok_or("not a domain name")?,
    ))
}

/// A domain setting.
pub(crate) fn domain(text: &str) -> TestResult<Setting> {
    Ok(Setting::Domain(
        DomainName::parse(text).ok_or("not a domain name")?,
    ))
}

/// The account `text`.
pub(crate) fn account(text: &str) -> TestResult<AccountName> {
    AccountName::parse(text).ok_or_else(|| "not an account name".into())
}

/// Every parser line the router received, in order; a secret-bearing line is not shown.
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

/// Whether the running configuration holds a line that starts with `prefix`.
pub(crate) fn holds(fixture: &Fixture, prefix: &str) -> TestResult<bool> {
    Ok(running(fixture)?
        .iter()
        .any(|line| line.starts_with(prefix)))
}
