//! What the policy route planner refuses before a request.
//!
//! A name the router does not list in its own spelling, a hostile or incomplete route, a route
//! already kept or hidden, a removal of a route not kept, and firmware without the command.

use kcc_domain::{
    DomainError,
    policies::dns_route::{apply::apply as apply_route, model::PolicyDnsRoute, plan::plan},
};

use super::{router, sent};
use crate::support::{Fixture, PROFILES, TestResult};

#[tokio::test]
async fn every_name_must_be_listed_with_the_routers_spelling_before_a_request() -> TestResult {
    let fixture = router().await?;
    let before = sent(&fixture);
    let refused = [
        ("policy9", "list-1", "ISP"),
        ("Policy9", "List-1", "ISP"),
        ("Policy9", "list-2", "ISP"),
        ("Policy9", "list-1", "isp"),
        ("Policy9", "list-1", "ISP9"),
    ];
    for (name, group, interface) in refused {
        let route = PolicyDnsRoute::through_interface(group, interface);
        let result = plan(fixture.context(), name, &route, true).await;
        assert!(
            matches!(result, Err(DomainError::ItemAbsent)),
            "{name} {group} {interface}: {result:?}"
        );
    }
    assert_eq!(sent(&fixture), before);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn a_hostile_or_incomplete_route_is_refused_before_a_request() -> TestResult {
    let fixture = router().await?;
    let before = sent(&fixture);
    for hostile in ["list-1; ip http", "list 1", "list-1\nip", "a|b", "\"q\""] {
        let route = PolicyDnsRoute::through_interface(hostile, "ISP");
        let result = plan(fixture.context(), "Policy9", &route, true).await;
        assert!(
            matches!(result, Err(DomainError::InvalidCliToken)),
            "{result:?}"
        );
    }
    let long = "l".repeat(65);
    let too_long = plan(
        fixture.context(),
        "Policy9",
        &PolicyDnsRoute::through_interface(&long, "ISP"),
        true,
    )
    .await;
    assert!(
        matches!(too_long, Err(DomainError::InvalidCliToken)),
        "{too_long:?}"
    );
    let mut no_target = PolicyDnsRoute::through_interface("list-1", "ISP");
    no_target.interface = None;
    for enabled in [true, false] {
        let result = plan(fixture.context(), "Policy9", &no_target, enabled).await;
        assert!(
            matches!(result, Err(DomainError::Validation { issues: _ })),
            "{result:?}"
        );
    }
    assert_eq!(sent(&fixture), before);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn a_route_the_policy_keeps_is_not_added_twice_or_hidden() -> TestResult {
    let fixture = router().await?;
    let mut changes = fixture.changes().await?;
    let through = PolicyDnsRoute::through_interface("list-1", "ISP");
    let added = plan(fixture.context(), "Policy9", &through, true).await?;
    drop(apply_route(&mut changes, fixture.context(), &added).await?);

    let mut with_flag = through.clone();
    with_flag.reject = true;
    let again = plan(fixture.context(), "Policy9", &with_flag, true).await;
    let mut behind_gateway = PolicyDnsRoute::through_interface("list-1", "Bridge0");
    behind_gateway.gateway = Some("192.0.2.1".to_owned());
    let behind = plan(fixture.context(), "Policy9", &behind_gateway, true).await?;
    drop(apply_route(&mut changes, fixture.context(), &behind).await?);
    let hidden = plan(
        fixture.context(),
        "Policy9",
        &PolicyDnsRoute::through_gateway("list-1", "192.0.2.1"),
        true,
    )
    .await;
    let ambiguous = plan(
        fixture.context(),
        "Policy9",
        &PolicyDnsRoute::through_gateway("list-1", "192.0.2.1"),
        false,
    )
    .await;

    assert!(matches!(again, Err(DomainError::ItemExists)), "{again:?}");
    assert!(matches!(hidden, Err(DomainError::ItemHidden)), "{hidden:?}");
    assert!(
        matches!(ambiguous, Err(DomainError::ItemAbsent)),
        "{ambiguous:?}"
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn removing_a_route_the_policy_does_not_keep_is_refused() -> TestResult {
    let fixture = router().await?;
    let before = sent(&fixture);
    for route in [
        PolicyDnsRoute::through_interface("list-1", "ISP"),
        PolicyDnsRoute::through_gateway("list-1", "192.0.2.1"),
    ] {
        let result = plan(fixture.context(), "Policy9", &route, false).await;
        assert!(matches!(result, Err(DomainError::ItemAbsent)), "{result:?}");
    }
    assert_eq!(sent(&fixture), before);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn firmware_without_the_command_refuses_the_plan_before_any_request() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let before = sent(&fixture);

        let result = plan(
            fixture.context(),
            "Policy0",
            &PolicyDnsRoute::through_interface("list-1", "ISP"),
            true,
        )
        .await;

        assert!(
            matches!(result, Err(DomainError::Validation { issues: _ })),
            "{result:?}"
        );
        assert_eq!(sent(&fixture), before);
        fixture.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_removal_whose_key_another_route_begins_with_is_refused() -> TestResult {
    let fixture = router().await?;
    for line in [
        "ip policy Policy9 dns-proxy route object-group list-1 192.0.2.1",
        "ip policy Policy9 dns-proxy route object-group list-1 192.0.2.1 ISP",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let before = sent(&fixture);

    let result = plan(
        fixture.context(),
        "Policy9",
        &PolicyDnsRoute::through_gateway("list-1", "192.0.2.1"),
        false,
    )
    .await;

    assert!(
        matches!(result, Err(DomainError::ItemAmbiguous)),
        "{result:?}"
    );
    assert_eq!(sent(&fixture), before);
    fixture.shutdown().await?;
    Ok(())
}
