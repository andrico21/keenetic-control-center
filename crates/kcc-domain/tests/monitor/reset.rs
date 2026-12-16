//! Resetting a capture: the rule and the run go, the other interfaces' rules stay, and the
//! sole rule's removal is verified when the parent node vanishes with it.

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    monitor::{change_request, plan, read},
};
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::{
    helpers::{configure, holds, name, running},
    support::{Fixture, TestResult},
};

/// The reset takes the rule and the running capture of its interface and leaves the rule of
/// another interface, which is verified as staying.
#[tokio::test]
async fn a_reset_removes_its_interface_and_keeps_the_others() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    configure(
        &fixture,
        &[
            "monitor capture interface Bridge0 timeout 1000",
            "monitor capture interface Bridge0 enable",
            "monitor capture interface ISP timeout 5000",
        ],
    );
    let operation = plan::plan_reset(fixture.context(), &name("Bridge0")?).await?;
    assert_eq!(operation.risk, Risk::Destructive);
    assert_eq!(operation.permission, Permission::Destructive);
    let mut changes = fixture.changes().await?;
    drop(
        changes
            .apply_cli(change_request(&operation, "Bridge0"))
            .await?,
    );
    assert!(!holds(&fixture, "monitor capture interface Bridge0")?);
    assert!(holds(
        &fixture,
        "monitor capture interface ISP timeout 5000"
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

/// The sole rule is removed and the verification accepts the family node being gone.
#[tokio::test]
async fn the_reset_of_the_sole_rule_is_verified() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    configure(
        &fixture,
        &["monitor capture interface Bridge0 timeout 1000"],
    );
    let operation = plan::plan_reset(fixture.context(), &name("Bridge0")?).await?;
    let mut changes = fixture.changes().await?;
    drop(
        changes
            .apply_cli(change_request(&operation, "Bridge0"))
            .await?,
    );
    assert!(
        running(&fixture)?
            .iter()
            .all(|line| !line.starts_with("monitor"))
    );
    fixture.shutdown().await?;
    Ok(())
}

/// A router that acknowledges the reset and keeps the rule fails the read-back.
#[tokio::test]
async fn a_router_that_keeps_the_rule_fails_the_reset() -> TestResult {
    let fixture = Fixture::spawn_with_faults(
        Firmware::V5_1,
        FaultInjection::default().silent_noop_path("parse"),
    )
    .await?;
    configure(
        &fixture,
        &["monitor capture interface Bridge0 timeout 1000"],
    );
    let operation = plan::plan_reset(fixture.context(), &name("Bridge0")?).await?;
    let mut changes = fixture.changes().await?;
    let outcome = changes
        .apply_cli(change_request(&operation, "Bridge0"))
        .await;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// Resetting what is not there, or under another letter case, is a typed refusal and sends
/// nothing; it never reaches another interface.
#[tokio::test]
async fn resetting_what_is_not_there_is_refused() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    configure(&fixture, &["monitor capture interface ISP timeout 5000"]);
    for spelling in ["Bridge0", "isp", "GigabitEthernet0/9"] {
        let outcome = plan::plan_reset(fixture.context(), &name(spelling)?).await;
        assert!(
            matches!(outcome, Err(DomainError::ItemAbsent)),
            "{spelling}: {outcome:?}"
        );
    }
    assert_eq!(fixture.commands_sent(), Vec::<String>::new());
    assert!(holds(
        &fixture,
        "monitor capture interface ISP timeout 5000"
    )?);
    fixture.shutdown().await?;
    Ok(())
}

/// The reset reads back that the interface's lines are gone and that every other interface's
/// line stays, by the words of each line.
#[tokio::test]
async fn the_reset_plan_reads_back_the_other_interfaces() -> TestResult {
    use kcc_app::workflow::PresencePredicate;

    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    configure(
        &fixture,
        &[
            "monitor capture interface Bridge0 timeout 1000",
            "monitor capture interface ISP timeout 5000",
        ],
    );
    let operation = plan::plan_reset(fixture.context(), &name("Bridge0")?).await?;
    let has = |words: &[&str], predicate: PresencePredicate| {
        operation.verify.iter().any(|spec| {
            spec.predicate == Some(predicate) && spec.expected == serde_json::json!(words)
        })
    };
    assert!(has(
        &["monitor", "capture", "interface", "Bridge0"],
        PresencePredicate::ConfigCommandAbsent
    ));
    assert!(has(
        &["monitor", "capture", "interface", "ISP", "timeout", "5000"],
        PresencePredicate::ConfigCommand
    ));
    fixture.shutdown().await?;
    Ok(())
}
