//! Starting a capture: listed first, refused while nothing bounds the capture or while it
//! runs, read back from the status of that very interface.

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    monitor::{change_request, plan, read},
};
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::{
    helpers::{configure, holds, name},
    support::{Fixture, TestResult},
};

/// A capture is never started unbounded: a rule with neither a duration nor a size is refused
/// as invalid and nothing is sent; a rule with either is started.
#[tokio::test]
async fn a_capture_nothing_bounds_is_not_started() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    configure(
        &fixture,
        &["monitor capture interface Bridge0 max-frame-size 1500"],
    );
    let outcome = plan::plan_start(fixture.context(), &name("Bridge0")?).await;
    assert!(
        matches!(outcome, Err(DomainError::Validation { issues: _ })),
        "{outcome:?}"
    );
    assert_eq!(fixture.commands_sent(), Vec::<String>::new());
    for bound in ["timeout 1000", "capture-size 64"] {
        configure(
            &fixture,
            &[&format!("monitor capture interface Bridge0 {bound}")],
        );
        let operation = plan::plan_start(fixture.context(), &name("Bridge0")?).await?;
        assert_eq!(operation.risk, Risk::Destructive, "{bound}");
        assert_eq!(operation.permission, Permission::Diagnostics, "{bound}");
        assert!(
            fixture
                .handle()
                .configure("monitor capture interface Bridge0 reset")
        );
        configure(
            &fixture,
            &["monitor capture interface Bridge0 max-frame-size 1500"],
        );
    }
    fixture.shutdown().await?;
    Ok(())
}

/// An interface with no rule, a spelling the router does not list and a capture that already
/// runs are each refused, and nothing is sent.
#[tokio::test]
async fn a_start_without_a_rule_or_a_second_start_is_refused() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let router = fixture.context();
    let absent = plan::plan_start(router, &name("Bridge0")?).await;
    assert!(matches!(absent, Err(DomainError::ItemAbsent)), "{absent:?}");
    configure(
        &fixture,
        &["monitor capture interface Bridge0 timeout 1000"],
    );
    let case = plan::plan_start(router, &name("bridge0")?).await;
    assert!(matches!(case, Err(DomainError::ItemAbsent)), "{case:?}");
    configure(&fixture, &["monitor capture interface Bridge0 enable"]);
    let running = plan::plan_start(router, &name("Bridge0")?).await;
    assert!(
        matches!(running, Err(DomainError::ItemExists)),
        "{running:?}"
    );
    assert_eq!(fixture.commands_sent(), Vec::<String>::new());
    fixture.shutdown().await?;
    Ok(())
}

/// The start is applied and read back from the status of the interface: the capture reports
/// started, and another interface's rule stays.
#[tokio::test]
async fn a_start_is_read_back_from_the_status_of_its_interface() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    configure(
        &fixture,
        &[
            "monitor capture interface Bridge0 timeout 1000",
            "monitor capture interface ISP timeout 5000",
        ],
    );
    let operation = plan::plan_start(fixture.context(), &name("Bridge0")?).await?;
    let mut changes = fixture.changes().await?;
    drop(
        changes
            .apply_cli(change_request(&operation, "Bridge0"))
            .await?,
    );
    let statuses = read::status(fixture.context()).await?;
    let started: Vec<&str> = statuses
        .iter()
        .filter(|row| row.started)
        .map(|row| row.interface.as_str())
        .collect();
    assert_eq!(started, ["Bridge0"]);
    assert!(holds(
        &fixture,
        "monitor capture interface ISP timeout 5000"
    )?);
    fixture.shutdown().await?;
    Ok(())
}

/// A router that acknowledges the start and does not run the capture fails the read-back, even
/// when another interface's capture runs.
#[tokio::test]
async fn a_router_that_does_not_start_the_capture_fails_the_read_back() -> TestResult {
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
    let operation = plan::plan_start(fixture.context(), &name("Bridge0")?).await?;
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
