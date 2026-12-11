//! The helpers of the telephony Web suites: a fixture whose router holds telephony lines and a call
//! history, and the running-configuration lines under a prefix.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test helpers are not rendered API documentation"
)]

use kcc_config::config_text::{flatten, parse};
use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
use serde_json::{Value, json};

use crate::support::{outcome::TestResult, web::Fixture};

/// A web fixture whose router `home` has a SIP line, a phone port and a call history of a
/// hundred and fifty calls.
pub(crate) async fn fixture() -> TestResult<Fixture> {
    faulted(FaultInjection::default()).await
}

/// As [`fixture`], over a router carrying `faults`.
pub(crate) async fn faulted(faults: FaultInjection) -> TestResult<Fixture> {
    let rows: Vec<Value> = (0_u32..150)
        .map(|index| json!({"number": format!("planted-number-{index}"), "type": "in"}))
        .collect();
    let fake = FakeRouter::builder(Profile::default())
        .faults(faults)
        .show_fixture("nvox/call-history", json!({"call": rows}))
        .build()?;
    let fixture = Fixture::with_router(fake).await?;
    for line in [
        "nvox sip line-1 login user-1",
        "nvox sip line-1 domain sip-1.example.invalid",
        "nvox fxs port 1 impedance 600",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    Ok(fixture)
}

/// The lines of the running configuration that begin with `prefix`, each as its words joined,
/// in the order the router holds them.
pub(crate) fn running(fixture: &Fixture, prefix: &str) -> TestResult<Vec<String>> {
    let ast = parse(&fixture.handle().running_config_text())?;
    Ok(flatten(&ast)
        .iter()
        .map(ToString::to_string)
        .filter(|line| line.starts_with(prefix))
        .collect())
}
