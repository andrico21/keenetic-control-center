//! Domain-list routes of connection policies: exact-spelling preconditions before any request,
//! the exact line sent, and a read-back that fails when the router keeps its old state.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "policies_dns_route/fixture.rs"]
mod fixture;
#[path = "policies_dns_route/refusals.rs"]
mod refusals;
mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    policies::{
        change::{apply, plan as policy},
        dns_route::{apply::apply as apply_route, model::PolicyDnsRoute, plan::plan, read::routes},
    },
};
use kcc_testkit::{FaultInjection, vlan_ports};
use serde_json::json;

use crate::support::{Fixture, TestResult};

/// A 5.2 router with the policy `Policy9` and the domain list `list-1`.
async fn router() -> TestResult<Fixture> {
    let fixture = fixture::spawn().await?;
    prepared(&fixture).await?;
    Ok(fixture)
}

/// Creates `Policy9` and `list-1` on `fixture`.
async fn prepared(fixture: &Fixture) -> TestResult {
    let mut changes = fixture.changes().await?;
    drop(
        apply::apply(
            &mut changes,
            fixture.context(),
            &policy::create(fixture.context(), "Policy9")?,
        )
        .await?,
    );
    assert!(
        fixture.handle().configure("object-group fqdn list-1"),
        "the domain list is accepted"
    );
    Ok(())
}

/// The command lines the router has been sent.
fn sent(fixture: &Fixture) -> Vec<String> {
    fixture
        .handle()
        .request_log()
        .iter()
        .filter_map(|record| record.command().map(ToOwned::to_owned))
        .collect()
}

#[tokio::test]
async fn an_added_route_reads_back_as_its_exact_line() -> TestResult {
    let fixture = router().await?;
    let mut route = PolicyDnsRoute::through_interface("list-1", "ISP");
    route.auto = true;
    let operation = plan(fixture.context(), "Policy9", &route, true).await?;
    let mut changes = fixture.changes().await?;

    drop(apply_route(&mut changes, fixture.context(), &operation).await?);

    let running = fixture.handle().running_config_text();
    assert!(
        running.contains("dns-proxy route object-group list-1 ISP auto"),
        "{running}"
    );
    let listed = routes(fixture.context()).await?;
    let policy = listed.iter().find(|row| row.policy == "Policy9");
    assert_eq!(policy.map(|row| row.routes.clone()), Some(vec![route]));
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn removing_the_sole_route_leaves_the_policy_without_one() -> TestResult {
    let fixture = router().await?;
    let route = PolicyDnsRoute::through_interface("list-1", "ISP");
    let mut changes = fixture.changes().await?;
    let added = plan(fixture.context(), "Policy9", &route, true).await?;
    drop(apply_route(&mut changes, fixture.context(), &added).await?);

    let removed = plan(fixture.context(), "Policy9", &route, false).await?;
    drop(apply_route(&mut changes, fixture.context(), &removed).await?);

    assert!(
        !fixture
            .handle()
            .running_config_text()
            .contains("dns-proxy route object-group list-1")
    );
    let listed = routes(fixture.context()).await?;
    assert_eq!(
        listed
            .iter()
            .find(|row| row.policy == "Policy9")
            .map(|row| row.routes.len()),
        Some(0)
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn a_removal_takes_the_named_route_and_no_neighbour() -> TestResult {
    let fixture = router().await?;
    let first = PolicyDnsRoute::through_interface("list-1", "ISP");
    let second = PolicyDnsRoute::through_interface("list-1", "Bridge0");
    let mut changes = fixture.changes().await?;
    for route in [&first, &second] {
        let added = plan(fixture.context(), "Policy9", route, true).await?;
        drop(apply_route(&mut changes, fixture.context(), &added).await?);
    }

    let removed = plan(fixture.context(), "Policy9", &first, false).await?;
    drop(apply_route(&mut changes, fixture.context(), &removed).await?);

    let running = fixture.handle().running_config_text();
    assert!(!running.contains("list-1 ISP"), "{running}");
    assert!(running.contains("list-1 Bridge0"), "{running}");
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn a_router_that_keeps_its_old_state_fails_the_read_back() -> TestResult {
    let tree = json!({"Policy9": {"dns-proxy": {"route": [
        {"group": "list-1", "interface": "Bridge0"}
    ]}}});
    let builder = fixture::builder()?.rc_fixture("/ip/policy", tree);
    let fixture = Fixture::spawn_builder(builder, None).await?;
    assert!(
        fixture.handle().configure("object-group fqdn list-1"),
        "the domain list is accepted"
    );
    let mut changes = fixture.changes().await?;
    let added = plan(
        fixture.context(),
        "Policy9",
        &PolicyDnsRoute::through_interface("list-1", "ISP"),
        true,
    )
    .await?;
    let removal = plan(
        fixture.context(),
        "Policy9",
        &PolicyDnsRoute::through_interface("list-1", "Bridge0"),
        false,
    )
    .await?;

    for operation in [added, removal] {
        let outcome = apply_route(&mut changes, fixture.context(), &operation).await;
        assert!(
            matches!(
                outcome,
                Err(DomainError::Workflow(WorkflowError::VerificationFailed {
                    field: _
                }))
            ),
            "{outcome:?}"
        );
    }
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn a_line_the_router_refuses_leaves_the_policy_as_it_was() -> TestResult {
    let faults = FaultInjection::default().fail_parse_matching("dns-proxy route object-group", 2);
    let fixture = Fixture::spawn_builder(fixture::builder()?.faults(faults), None).await?;
    prepared(&fixture).await?;
    let mut changes = fixture.changes().await?;
    let route = PolicyDnsRoute::through_interface("list-1", "ISP");
    let added = plan(fixture.context(), "Policy9", &route, true).await?;

    let refused = apply_route(&mut changes, fixture.context(), &added).await;

    assert!(refused.is_err(), "{refused:?}");
    let running = fixture.handle().running_config_text();
    assert!(
        !running.contains("dns-proxy route object-group"),
        "{running}"
    );
    let listed = routes(fixture.context()).await?;
    assert_eq!(
        listed
            .iter()
            .find(|row| row.policy == "Policy9")
            .map(|row| row.routes.len()),
        Some(0)
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn a_port_keyed_by_number_is_named_by_its_own_id_in_the_line() -> TestResult {
    let builder = fixture::builder()?
        .show_fixture("interface", vlan_ports::listing())
        .faults(vlan_ports::faults());
    let fixture = Fixture::spawn_builder(builder, None).await?;
    prepared(&fixture).await?;
    let mut changes = fixture.changes().await?;
    let route = PolicyDnsRoute::through_interface("list-1", "2");
    let added = plan(fixture.context(), "Policy9", &route, true).await?;

    drop(apply_route(&mut changes, fixture.context(), &added).await?);

    let running = fixture.handle().running_config_text();
    assert!(
        running.contains("dns-proxy route object-group list-1 GigabitEthernet0/2"),
        "{running}"
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}
