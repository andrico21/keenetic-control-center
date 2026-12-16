//! The read-back of a rule: a router that keeps the old state fails the change, the neighbours
//! and the replaced line are read back, and a refused line leaves the capture stopped.

use kcc_app::workflow::{PresencePredicate, WorkflowError};
use kcc_domain::monitor::{
    change_request, plan, read,
    spec::{RawRule, RuleSpec},
};
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::{
    helpers::{bounded, configure, holds, name},
    support::{Fixture, TestResult},
};
/// A router that acknowledges the change and keeps the old state fails the read-back of the
/// changed field, even when another interface holds the value the change sets.
#[tokio::test]
async fn a_router_that_keeps_the_old_value_fails_the_read_back() -> TestResult {
    let fixture = Fixture::spawn_with_faults(
        Firmware::V5_1,
        FaultInjection::default().silent_noop_path("parse"),
    )
    .await?;
    configure(
        &fixture,
        &[
            "monitor capture interface Bridge0 timeout 1000",
            "monitor capture interface ISP timeout 5000",
        ],
    );
    let operation = plan::plan_set(
        fixture.context(),
        &name("Bridge0")?,
        &bounded("5000", "1500")?,
    )
    .await?;
    let mut changes = fixture.changes().await?;
    let outcome = changes
        .apply_cli(change_request(&operation, "Bridge0"))
        .await;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    assert!(holds(
        &fixture,
        "monitor capture interface Bridge0 timeout 1000"
    )?);
    fixture.shutdown().await?;
    Ok(())
}

/// The other interfaces' lines, and the other fields of the same interface, are read back as
/// staying; the line a replaced field held is read back as gone.
#[tokio::test]
async fn the_plan_reads_back_the_neighbours_and_the_replaced_line() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    configure(
        &fixture,
        &[
            "monitor capture interface Bridge0 timeout 1000",
            "monitor capture interface Bridge0 buffer-size 512",
            "monitor capture interface ISP timeout 5000",
        ],
    );
    let operation = plan::plan_set(
        fixture.context(),
        &name("Bridge0")?,
        &bounded("2000", "1500")?,
    )
    .await?;
    let expected = |words: &[&str], predicate: PresencePredicate| {
        operation.verify.iter().any(|spec| {
            spec.predicate == Some(predicate) && spec.expected == serde_json::json!(words)
        })
    };
    let kept = PresencePredicate::ConfigCommand;
    let gone = PresencePredicate::ConfigCommandAbsent;
    assert!(expected(
        &[
            "monitor",
            "capture",
            "interface",
            "Bridge0",
            "timeout",
            "2000"
        ],
        kept
    ));
    assert!(expected(
        &[
            "monitor",
            "capture",
            "interface",
            "Bridge0",
            "buffer-size",
            "512"
        ],
        kept
    ));
    assert!(expected(
        &["monitor", "capture", "interface", "ISP", "timeout", "5000"],
        kept
    ));
    assert!(expected(
        &[
            "monitor",
            "capture",
            "interface",
            "Bridge0",
            "timeout",
            "1000"
        ],
        gone
    ));
    assert!(!expected(
        &[
            "monitor",
            "capture",
            "interface",
            "Bridge0",
            "timeout",
            "1000"
        ],
        kept
    ));
    fixture.shutdown().await?;
    Ok(())
}

/// A router that refuses one line of a rule still takes the lines after it, as every batch does:
/// the change fails, the capture is never started, and nothing else of the rule is lost.
#[tokio::test]
async fn a_refused_line_of_a_rule_fails_the_change_and_leaves_the_capture_stopped() -> TestResult {
    let fixture = Fixture::spawn_with_faults(
        Firmware::V5_1,
        FaultInjection::default().fail_parse_matching("buffer-size", 1),
    )
    .await?;
    let spec = RuleSpec::parse(&RawRule {
        buffer_kb: Some("2048"),
        timeout_ms: Some("5000"),
        ..RawRule::default()
    })?;
    let operation = plan::plan_set(fixture.context(), &name("Bridge0")?, &spec).await?;
    let mut changes = fixture.changes().await?;

    let outcome = changes
        .apply_cli(change_request(&operation, "Bridge0"))
        .await;

    assert!(outcome.is_err(), "{outcome:?}");
    assert!(!holds(
        &fixture,
        "monitor capture interface Bridge0 buffer-size"
    )?);
    assert!(holds(
        &fixture,
        "monitor capture interface Bridge0 timeout 5000"
    )?);
    assert!(!holds(
        &fixture,
        "monitor capture interface Bridge0 enable"
    )?);
    assert!(
        read::status(fixture.context())
            .await?
            .iter()
            .all(|row| !row.started)
    );
    fixture.shutdown().await?;
    Ok(())
}
