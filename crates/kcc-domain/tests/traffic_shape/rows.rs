//! Todo 44 (B4): the row of a client: a client the router lists twice, the exact-row read-back
//! by MAC address, and a MAC address typed in the other letter case.

use kcc_app::workflow::WorkflowError;
use kcc_domain::{DomainError, traffic_shape};
use kcc_testkit::FaultInjection;
use serde_json::json;

use crate::{
    limit, limit_lines, removals,
    support::{Fixture, PROFILES, TestResult},
};

/// Todo 44 (B4): a client the router lists twice is ambiguous: nothing is sent, so no row the
/// router keeps under that key is ever removed for the other.
#[tokio::test]
async fn a_client_the_router_lists_twice_is_ambiguous_and_nothing_is_sent() -> TestResult {
    let faults = FaultInjection::default().rc_override(
        "/ip/traffic-shape",
        json!({"host": [
            {"mac": "02:00:00:00:44:01", "rate": 1000_u32},
            {"mac": "02:00:00:00:44:01", "rate": 2000_u32},
            {"mac": "02:00:00:00:44:02", "rate": 3000_u32}
        ]}),
    );
    let fixture = Fixture::spawn_with_faults(PROFILES[1], faults).await?;

    let refused =
        traffic_shape::plan_remove_client(fixture.context(), "02:00:00:00:44:01".parse()?).await;
    let neighbour =
        traffic_shape::plan_remove_client(fixture.context(), "02:00:00:00:44:02".parse()?).await;

    assert!(
        matches!(refused, Err(DomainError::ItemAmbiguous)),
        "{refused:?}"
    );
    assert!(neighbour.is_ok(), "{neighbour:?}");
    assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44 (B4): a line the router applied does not verify while `show rc` lists the same
/// rate only for a neighbour: the row is read back by the MAC address.
#[tokio::test]
async fn a_neighbours_row_with_the_same_rate_never_verifies_the_written_limit() -> TestResult {
    let neighbour_only = json!({"host": [{"mac": "02:00:00:00:44:02", "rate": 5000_u32}]});
    let faults = FaultInjection::default().rc_override("/ip/traffic-shape", neighbour_only);
    let fixture = Fixture::spawn_with_faults(PROFILES[1], faults).await?;
    let mut changes = fixture.changes().await?;
    let plan = traffic_shape::plan_client(
        fixture.context(),
        "02:00:00:00:44:01".parse()?,
        &limit(5000)?,
    )
    .await?;

    let outcome = traffic_shape::apply(&mut changes, &plan).await;

    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "the router applied the line, but its row shows another client: {outcome:?}"
    );
    assert_eq!(
        limit_lines(&fixture.handle().running_config_text()),
        ["ip traffic-shape host 02:00:00:00:44:01 rate 5000"]
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44 (B4): a router that still lists the removed client's row fails the removal, though
/// the line is gone from its running configuration.
#[tokio::test]
async fn a_row_the_router_still_lists_fails_the_removal() -> TestResult {
    let still_listed = json!({"host": [{"mac": "02:00:00:00:44:01", "rate": 5000_u32}]});
    let faults = FaultInjection::default().rc_override("/ip/traffic-shape", still_listed);
    let fixture = Fixture::spawn_with_faults(PROFILES[1], faults).await?;
    assert!(
        fixture
            .handle()
            .configure("ip traffic-shape host 02:00:00:00:44:01 rate 5000")
    );
    let mut changes = fixture.changes().await?;
    let plan =
        traffic_shape::plan_remove_client(fixture.context(), "02:00:00:00:44:01".parse()?).await?;

    let outcome = traffic_shape::apply(&mut changes, &plan).await;

    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "the line is gone, but the router still lists the row: {outcome:?}"
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44 (B4): a client the router lists in upper case is removed by the same address typed in
/// lower case, by the spelling the router lists, and the neighbour's row stays.
#[tokio::test]
async fn a_mac_the_router_lists_in_upper_case_is_removed_by_its_lower_case_address() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    for mac in ["02:00:00:00:44:0A", "02:00:00:00:44:0B"] {
        assert!(
            fixture
                .handle()
                .configure(&format!("ip traffic-shape host {mac} rate 5000"))
        );
    }
    let mut changes = fixture.changes().await?;

    let plan =
        traffic_shape::plan_remove_client(fixture.context(), "02:00:00:00:44:0a".parse()?).await?;
    drop(traffic_shape::apply(&mut changes, &plan).await?);

    assert_eq!(
        removals(&fixture),
        ["no ip traffic-shape host 02:00:00:00:44:0A"]
    );
    assert_eq!(
        limit_lines(&fixture.handle().running_config_text()),
        ["ip traffic-shape host 02:00:00:00:44:0B rate 5000"]
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}
