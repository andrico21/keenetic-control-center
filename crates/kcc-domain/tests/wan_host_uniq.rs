//! The PPPoE Host-Uniq tag of a connection on a router that reports KeeneticOS 5.2: its read,
//! and its plans to set and clear it.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use std::process;

use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    wan::{self, host_uniq},
};
use kcc_rci::ObjectName;
use kcc_testkit::{
    FakeRouter, FakeRouterBuilder, FaultInjection, RequestRecord,
    model::{Model, Profile},
};

use crate::support::{Fixture, TestResult};

/// The fake as a router that reports 5.2.2, with `faults`.
fn router(faults: FaultInjection) -> FakeRouterBuilder {
    FakeRouter::builder(Profile::latest(Model::Kn1811))
        .firmware("5.2.2", "5.02.C.2.0-1")
        .faults(faults)
}

/// A 5.2.2 router with the PPPoE connections `names` and nothing else new: each is the
/// interface the router lists with a stored password, as a router that was set up has it.
async fn with_connections(builder: FakeRouterBuilder, names: &[&str]) -> TestResult<Fixture> {
    let fixture = Fixture::spawn_builder(builder, None).await?;
    for name in names {
        let line = format!(
            "interface {name} authentication password planted-password-{}",
            process::id()
        );
        assert!(fixture.handle().configure(&line), "{name}");
    }
    Ok(fixture)
}

/// Plans and sends the tag `tag` for `name`, the one request of the change.
async fn send(
    fixture: &Fixture,
    name: &str,
    tag: Option<&str>,
) -> TestResult<Result<(), WorkflowError>> {
    let object = ObjectName::try_from(name.to_owned())?;
    let operation = host_uniq::plan(fixture.context(), name, tag).await?;
    let mut changes = fixture.changes().await?;
    let outcome = changes
        .apply_cli(wan::change_request(&object, &operation)?)
        .await;
    drop(changes);
    Ok(outcome.map(drop))
}

/// How many parser lines the router has received.
fn lines_received(fixture: &Fixture) -> usize {
    fixture
        .handle()
        .request_log()
        .iter()
        .flat_map(RequestRecord::commands)
        .count()
}

/// A tag is sent in lower case, read back as the connection's row and listed.
#[tokio::test]
async fn a_tag_is_set_in_lower_case_and_read_back() -> TestResult {
    let fixture = with_connections(router(FaultInjection::default()), &["PPPoE0"]).await?;

    let outcome = send(&fixture, "PPPoE0", Some("0A1B2c")).await?;
    let rows = host_uniq::read(fixture.context()).await?;
    let running = fixture.handle().running_config_text();
    fixture.shutdown().await?;

    assert!(outcome.is_ok(), "{outcome:?}");
    assert!(
        running.contains("pppoe host-uniq 0a1b2c"),
        "the tag is sent in lower case: {running}"
    );
    let [row] = rows.as_slice() else {
        return Err(format!("one PPPoE connection, not {rows:?}").into());
    };
    assert_eq!(
        (row.id.as_str(), row.host_uniq.as_deref()),
        ("PPPoE0", Some("0a1b2c"))
    );
    Ok(())
}

/// A tag that is not an even number of 2 to 64 hexadecimal digits is refused before any line.
#[tokio::test]
async fn a_tag_that_breaks_the_rule_is_refused_before_anything_is_sent() -> TestResult {
    let fixture = with_connections(router(FaultInjection::default()), &["PPPoE0"]).await?;
    let before = lines_received(&fixture);
    let too_long = "ab".repeat(33);

    for tag in [
        "",
        "a",
        "abc",
        "zz",
        "0g",
        "0a 1b",
        "0a1b\nreboot",
        "0a1b;0a1b",
        too_long.as_str(),
    ] {
        let refused = host_uniq::plan(fixture.context(), "PPPoE0", Some(tag)).await;
        assert!(
            matches!(refused, Err(DomainError::Validation { issues: _ })),
            "{tag:?}: {refused:?}"
        );
    }
    let longest = "ab".repeat(32);
    let accepted = host_uniq::plan(fixture.context(), "PPPoE0", Some(&longest)).await;
    let after = lines_received(&fixture);
    fixture.shutdown().await?;

    assert!(accepted.is_ok(), "{accepted:?}");
    assert_eq!(before, after);
    Ok(())
}

/// The connection must be listed as a PPPoE connection with the router's exact spelling.
#[tokio::test]
async fn the_connection_must_be_listed_as_pppoe_in_its_exact_spelling() -> TestResult {
    let fixture = with_connections(router(FaultInjection::default()), &["PPPoE0"]).await?;
    let before = lines_received(&fixture);

    for typed in ["pppoe0", "PPPOE0", "0", "PPPoE00", "PPPoE1", "ISP"] {
        let refused = host_uniq::plan(fixture.context(), typed, Some("0a1b")).await;
        assert!(
            matches!(refused, Err(DomainError::ItemAbsent)),
            "{typed}: {refused:?}"
        );
    }
    let after = lines_received(&fixture);
    fixture.shutdown().await?;

    assert_eq!(before, after);
    Ok(())
}

/// A tag is cleared with the connection's other tags left alone, the sole tag included, and
/// clearing a tag that is not set is refused.
#[tokio::test]
async fn a_tag_is_cleared_and_a_tag_that_is_not_set_is_refused() -> TestResult {
    let fixture =
        with_connections(router(FaultInjection::default()), &["PPPoE0", "PPPoE1"]).await?;
    send(&fixture, "PPPoE0", Some("0a1b")).await??;
    send(&fixture, "PPPoE1", Some("2c3d")).await??;

    let first = send(&fixture, "PPPoE0", None).await?;
    let neighbour_kept = host_uniq::read(fixture.context()).await?;
    let second = send(&fixture, "PPPoE1", None).await?;
    let none_left = host_uniq::read(fixture.context()).await?;
    let before = lines_received(&fixture);
    let again = host_uniq::plan(fixture.context(), "PPPoE1", None).await;
    let after = lines_received(&fixture);
    fixture.shutdown().await?;

    assert!(first.is_ok() && second.is_ok(), "{first:?} {second:?}");
    let tags = |rows: &[host_uniq::HostUniq]| {
        rows.iter()
            .map(|row| (row.id.clone(), row.host_uniq.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        tags(&neighbour_kept),
        [
            ("PPPoE0".to_owned(), None),
            ("PPPoE1".to_owned(), Some("2c3d".to_owned()))
        ]
    );
    assert_eq!(
        tags(&none_left),
        [("PPPoE0".to_owned(), None), ("PPPoE1".to_owned(), None)]
    );
    assert!(matches!(again, Err(DomainError::ItemAbsent)), "{again:?}");
    assert_eq!(before, after);
    Ok(())
}

/// The read-back holds the tag of every other connection beside the one that is set.
#[tokio::test]
async fn the_read_back_holds_the_tags_of_the_other_connections() -> TestResult {
    let fixture =
        with_connections(router(FaultInjection::default()), &["PPPoE0", "PPPoE1"]).await?;
    send(&fixture, "PPPoE1", Some("2c3d")).await??;

    let operation = host_uniq::plan(fixture.context(), "PPPoE0", Some("0a1b")).await?;
    let request = wan::change_request(&ObjectName::try_from("PPPoE0".to_owned())?, &operation)?;
    fixture.shutdown().await?;

    let fields = request
        .verify
        .iter()
        .map(|check| check.field.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        fields,
        [
            "/interface/PPPoE0/pppoe/host-uniq",
            "/interface/PPPoE1/pppoe/host-uniq"
        ]
    );
    Ok(())
}

/// A router that answers the line and applies nothing is never reported done, whether the tag
/// is set over an old one or cleared.
#[tokio::test]
async fn a_router_that_applies_nothing_is_never_reported_done() -> TestResult {
    let faults = FaultInjection::default().silent_noop_path("parse");
    for tag in [Some("2c3d"), None] {
        let planted = with_connections(router(faults.clone()), &["PPPoE0"]).await?;
        assert!(
            planted
                .handle()
                .configure("interface PPPoE0 pppoe host-uniq 0a1b")
        );
        let outcome = send(&planted, "PPPoE0", tag).await?;
        let kept = planted.handle().running_config_text();
        planted.shutdown().await?;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{tag:?}: {outcome:?}"
        );
        assert!(kept.contains("pppoe host-uniq 0a1b"), "{tag:?}: {kept}");
    }
    Ok(())
}

/// The change is a management change when no interface can be told apart from the one kcc
/// reaches the router through, and an ordinary write for a connection that is not it.
#[tokio::test]
async fn the_change_is_a_management_change_where_the_connection_may_carry_kcc() -> TestResult {
    let reached = with_connections(router(FaultInjection::default()), &["PPPoE0"]).await?;
    let ordinary = host_uniq::plan(reached.context(), "PPPoE0", Some("0a1b")).await?;
    reached.shutdown().await?;

    let unreached = Fixture::spawn_unreached_builder(router(FaultInjection::default())).await?;
    let line = format!(
        "interface PPPoE0 authentication password planted-password-{}",
        process::id()
    );
    assert!(unreached.handle().configure(&line));
    let set = host_uniq::plan(unreached.context(), "PPPoE0", Some("0a1b")).await?;
    unreached.shutdown().await?;

    assert_eq!(ordinary.risk, Risk::Write);
    assert_eq!(set.risk, Risk::Management);
    Ok(())
}

/// A router that reports 5.1 has no such command: the plan is refused before any line.
#[tokio::test]
async fn a_router_without_the_command_refuses_the_plan_unsent() -> TestResult {
    let older = FakeRouter::builder(Profile::latest(Model::Kn1811));
    let fixture = with_connections(older, &["PPPoE0"]).await?;
    let before = lines_received(&fixture);

    let refused = host_uniq::plan(fixture.context(), "PPPoE0", Some("0a1b")).await;
    let after = lines_received(&fixture);
    fixture.shutdown().await?;

    assert!(
        matches!(refused, Err(DomainError::Validation { issues: _ })),
        "{refused:?}"
    );
    assert_eq!(before, after);
    Ok(())
}
