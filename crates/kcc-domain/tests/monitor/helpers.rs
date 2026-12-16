//! Shared helpers of the packet capture suites.

use kcc_config::config_text::{flatten, parse};
use kcc_domain::monitor::spec::{RawRule, RuleSpec};
use kcc_rci::ObjectName;

use crate::support::{Fixture, TestResult};

/// The interface name `text`.
pub(crate) fn name(text: &str) -> TestResult<ObjectName> {
    Ok(text.parse()?)
}

/// A rule that bounds the capture by `timeout` milliseconds and keeps frames of `frame` bytes.
pub(crate) fn bounded(timeout: &str, frame: &str) -> TestResult<RuleSpec> {
    Ok(RuleSpec::parse(&RawRule {
        timeout_ms: Some(timeout),
        frame_bytes: Some(frame),
        ..RawRule::default()
    })?)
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

/// Configures `lines` on the router, each one accepted.
pub(crate) fn configure(fixture: &Fixture, lines: &[&str]) {
    for line in lines {
        assert!(fixture.handle().configure(line), "{line}");
    }
}
