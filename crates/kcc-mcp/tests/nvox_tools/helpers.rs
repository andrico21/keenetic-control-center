//! The helpers of the telephony MCP suites: a lab over a fake router that holds the telephony
//! lines, and the calls of `kcc_nvox_write` on it.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test helpers are not rendered API documentation"
)]

use kcc_app::permissions::Role;
use kcc_config::config_text::{flatten, parse};
use kcc_testkit::{FakeRouter, FaultInjection, model::Profile};
use serde_json::{Value, json};

use crate::lab::{Lab, Reply, TestResult};

/// A lab of one fake `lab-1` with the telephony `lines` configured, driven by `role`.
pub(crate) async fn lab(role: Role, lines: &[&str], destructive: bool) -> TestResult<Lab> {
    faulted(role, lines, (destructive, FaultInjection::default())).await
}

/// As [`lab`], over a router carrying `faults`.
pub(crate) async fn faulted(
    role: Role,
    lines: &[&str],
    (destructive, faults): (bool, FaultInjection),
) -> TestResult<Lab> {
    let rows: Vec<Value> = (0_u32..150)
        .map(|index| json!({"number": format!("planted-number-{index}"), "type": "in"}))
        .collect();
    let fake = FakeRouter::builder(Profile::default())
        .faults(faults)
        .show_fixture("nvox/call-history", json!({"call": rows}))
        .build()?;
    let lab = Lab::start_with_destructive(vec![("lab-1", fake)], role, destructive).await?;
    for line in lines {
        assert!(lab.router("lab-1")?.configure(line), "{line}");
    }
    Ok(lab)
}

/// The call of `op` with `arguments` on `lab-1`, confirmed when `confirm`.
pub(crate) fn call(op: &str, arguments: Value, confirm: bool) -> Value {
    let mut object = if let Value::Object(found) = arguments {
        found
    } else {
        serde_json::Map::new()
    };
    drop(object.insert("host".to_owned(), json!("lab-1")));
    drop(object.insert("op".to_owned(), json!(op)));
    if confirm {
        drop(object.insert("confirm".to_owned(), json!(true)));
    }
    Value::Object(object)
}

/// The reply of `kcc_nvox_write` for `op`.
pub(crate) async fn write(
    lab: &Lab,
    op: &str,
    arguments: Value,
    confirm: bool,
) -> TestResult<Reply> {
    lab.call("kcc_nvox_write", call(op, arguments, confirm), false)
        .await
}

/// The running-configuration lines that begin with `prefix`, each as its words joined, in the
/// order the router holds them.
pub(crate) fn running(lab: &Lab, prefix: &str) -> TestResult<Vec<String>> {
    let ast = parse(&lab.router("lab-1")?.running_config_text())?;
    Ok(flatten(&ast)
        .iter()
        .map(ToString::to_string)
        .filter(|line| line.starts_with(prefix))
        .collect())
}
