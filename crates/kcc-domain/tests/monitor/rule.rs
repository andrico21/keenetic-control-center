//! The plan of a capture rule: listed first in the router's exact spelling, one validated
//! line per field, every line and every neighbour read back, the capture never switched on.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    configuration::SafetyNet,
    monitor::{
        change_request, plan,
        spec::{RawRule, RuleSpec},
    },
};
use kcc_testkit::model::Firmware;

use crate::{
    helpers::{bounded, holds, name},
    support::{Fixture, PROFILES, TestResult, refused_by_catalog},
};

/// An interface the router does not list in exactly that spelling is absent: nothing is sent,
/// for a case variant, a prefix and a name no row has.
#[tokio::test]
async fn an_interface_that_is_not_listed_in_its_exact_spelling_is_refused() -> TestResult {
    let spec = bounded("1000", "1500")?;
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for spelling in [
            "bridge0",
            "BRIDGE0",
            "Bridge",
            "Bridge1",
            "GigabitEthernet0/9",
        ] {
            let outcome = plan::plan_set(fixture.context(), &name(spelling)?, &spec).await;
            assert!(
                matches!(outcome, Err(DomainError::ItemAbsent)) || refused_by_catalog(&outcome),
                "{firmware:?} {spelling}: {outcome:?}"
            );
        }
        assert_eq!(
            fixture.commands_sent(),
            Vec::<String>::new(),
            "{firmware:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The plan is the catalog's own class and permission, holds one line per field in the router's
/// spelling, names the row's id, and never contains the line that switches the capture on.
#[tokio::test]
async fn a_rule_is_a_destructive_plan_of_one_line_per_field_that_never_starts_the_capture()
-> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let spec = RuleSpec::parse(&RawRule {
        direction: Some("both"),
        buffer_kb: Some("2048"),
        capture_kb: Some("10240"),
        timeout_ms: Some("60000"),
        frame_bytes: Some("1500"),
        filter: Some("tcp port 443"),
        promiscuous: true,
        monitor_mode: true,
    })?;
    let operation = plan::plan_set(fixture.context(), &name("Bridge0")?, &spec).await?;
    assert_eq!(operation.risk, Risk::Destructive);
    assert_eq!(operation.permission, Permission::Diagnostics);
    assert_eq!(
        SafetyNet::required(operation.permission, operation.risk),
        [
            Permission::Diagnostics,
            Permission::Read,
            Permission::Destructive
        ],
        "a capture needs the diagnostics, read and destructive permissions"
    );
    let lines: Vec<String> = operation
        .commands
        .iter()
        .filter_map(|command| command.expose_for_send().ok())
        .map(|line| (*line).clone())
        .collect();
    assert_eq!(lines.len(), 8, "{lines:?}");
    assert!(
        lines
            .iter()
            .all(|line| line.starts_with("monitor capture interface Bridge0 "))
    );
    assert!(
        !lines.iter().any(|line| line.ends_with(" enable")),
        "{lines:?}"
    );
    assert!(
        lines.contains(&"monitor capture interface Bridge0 filter \"tcp port 443\"".to_owned())
    );
    assert_eq!(fixture.commands_sent(), Vec::<String>::new());
    fixture.shutdown().await?;
    Ok(())
}

/// The rule is applied, every line is read back from the running configuration, a quoted
/// filter included, and the capture is not started.
#[tokio::test]
async fn a_rule_is_applied_and_read_back_line_by_line() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let spec = RuleSpec::parse(&RawRule {
        filter: Some("tcp port 443"),
        timeout_ms: Some("60000"),
        ..RawRule::default()
    })?;
    let operation = plan::plan_set(fixture.context(), &name("Bridge0")?, &spec).await?;
    let mut changes = fixture.changes().await?;
    drop(
        changes
            .apply_cli(change_request(&operation, "Bridge0"))
            .await?,
    );
    assert!(holds(
        &fixture,
        "monitor capture interface Bridge0 timeout 60000"
    )?);
    assert!(holds(&fixture, "monitor capture interface Bridge0 filter")?);
    assert!(!holds(
        &fixture,
        "monitor capture interface Bridge0 enable"
    )?);
    fixture.shutdown().await?;
    Ok(())
}

/// A firmware whose catalog lacks the capture commands refuses the plan before any request.
#[tokio::test]
async fn a_firmware_without_the_capture_commands_refuses_the_plan() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V4_3).await?;
    let outcome = plan::plan_set(
        fixture.context(),
        &name("Bridge0")?,
        &bounded("1000", "1500")?,
    )
    .await;
    assert!(refused_by_catalog(&outcome), "{outcome:?}");
    assert_eq!(fixture.commands_sent(), Vec::<String>::new());
    fixture.shutdown().await?;
    Ok(())
}

/// A direction typed in any letter case is sent in the router's own word, so the line the catalog
/// validates and the line read back are the same.
#[tokio::test]
async fn a_direction_typed_in_any_case_is_sent_as_the_routers_word() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let spec = RuleSpec::parse(&RawRule {
        direction: Some("BOTH"),
        ..RawRule::default()
    })?;
    let operation = plan::plan_set(fixture.context(), &name("Bridge0")?, &spec).await?;
    let lines: Vec<String> = operation
        .commands
        .iter()
        .filter_map(|command| command.expose_for_send().ok())
        .map(|line| (*line).clone())
        .collect();
    assert_eq!(lines, ["monitor capture interface Bridge0 direction both"]);
    fixture.shutdown().await?;
    Ok(())
}

/// The class comes from the catalog line by line, so a rule of numbers and flags only, with
/// no filter, is as destructive as one with a filter.
#[tokio::test]
async fn a_rule_without_a_filter_is_as_destructive_as_one_with_it() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let operation = plan::plan_set(
        fixture.context(),
        &name("Bridge0")?,
        &bounded("1000", "1500")?,
    )
    .await?;
    assert_eq!(operation.risk, Risk::Destructive);
    assert_eq!(operation.permission, Permission::Diagnostics);
    fixture.shutdown().await?;
    Ok(())
}
