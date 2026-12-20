//! What the tracking planners refuse before a request, and a line the router refuses.

use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    routing::tracking::{apply::apply, model::VrrpTrack, plan, read::tracking},
};
use kcc_testkit::{FaultInjection, vlan_ports};

use super::{attached, fixture, router, run, sent};
use crate::support::{Fixture, PROFILES, TestResult};

#[tokio::test]
async fn names_must_be_listed_with_the_routers_spelling_before_a_request() -> TestResult {
    let fixture = router().await?;
    attached(&fixture, "T1").await?;
    let before = sent(&fixture);
    let context = fixture.context();

    let absent = [
        plan::add_ip_routing(context, "9", "isp").await,
        plan::add_ip_routing(context, "9", "Nowhere0").await,
        plan::remove(context, "t1").await,
        plan::detach(context, "bridge0", 1, "T1").await,
        plan::detach(context, "Bridge0", 1, "t1").await,
        plan::detach(context, "Bridge0", 2, "T1").await,
        plan::attach(context, &VrrpTrack::new("bridge0", 1, "T1", 5)).await,
        plan::attach(context, &VrrpTrack::new("Bridge0", 2, "T1", 5)).await,
        plan::attach(context, &VrrpTrack::new("Bridge0", 1, "t1", 5)).await,
    ];

    for outcome in absent {
        assert!(
            matches!(outcome, Err(DomainError::ItemAbsent)),
            "{outcome:?}"
        );
    }
    let exists = plan::add_list_boolean(context, "T1", "and").await;
    assert!(matches!(exists, Err(DomainError::ItemExists)), "{exists:?}");
    assert_eq!(sent(&fixture), before);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn hostile_or_out_of_range_values_are_refused_before_a_request() -> TestResult {
    let fixture = router().await?;
    attached(&fixture, "1").await?;
    let before = sent(&fixture);
    let context = fixture.context();

    let words = [
        plan::add_ip_routing(context, "1; ip http", "ISP").await,
        plan::add_ip_routing(context, "a b", "ISP").await,
        plan::add_list_boolean(context, "2", "and\nip").await,
        plan::add_list_boolean(context, "2 3", "and").await,
    ];
    let ranges = [
        plan::attach(context, &VrrpTrack::new("Bridge0", 0, "1", 5)).await,
        plan::attach(context, &VrrpTrack::new("Bridge0", 256, "1", 5)).await,
        plan::attach(context, &VrrpTrack::new("Bridge0", 1, "1", 0)).await,
        plan::attach(context, &VrrpTrack::new("Bridge0", 1, "1", 256)).await,
    ];

    for outcome in words {
        assert!(
            matches!(outcome, Err(DomainError::InvalidCliToken)),
            "{outcome:?}"
        );
    }
    for outcome in ranges {
        assert!(
            matches!(outcome, Err(DomainError::Validation { issues: _ })),
            "{outcome:?}"
        );
    }
    assert_eq!(sent(&fixture), before);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn firmware_without_the_commands_refuses_every_plan_before_any_request() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let before = sent(&fixture);
        let context = fixture.context();

        let refused = [
            plan::add_ip_routing(context, "1", "ISP").await,
            plan::add_list_boolean(context, "1", "and").await,
        ];

        for outcome in refused {
            assert!(
                matches!(outcome, Err(DomainError::Validation { issues: _ })),
                "{outcome:?}"
            );
        }
        assert_eq!(sent(&fixture), before);
        fixture.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_line_the_router_refuses_leaves_the_tracking_as_it_was() -> TestResult {
    for refused in ["track ip-routing", "vrrp group 1 track"] {
        let faults = FaultInjection::default().fail_parse_matching(refused, 1);
        let fixture = Fixture::spawn_builder(fixture::builder()?.faults(faults), None).await?;
        assert!(
            fixture.handle().configure("interface Bridge0 vrrp group 1"),
            "the VRRP group is accepted"
        );
        let context = fixture.context();
        let before = tracking(context).await?;
        let operation = if refused == "track ip-routing" {
            plan::add_ip_routing(context, "1", "ISP").await?
        } else {
            assert!(
                fixture
                    .handle()
                    .configure("track ip-routing 1 interface ISP")
            );
            plan::attach(context, &VrrpTrack::new("Bridge0", 1, "1", 10)).await?
        };
        let expected = if refused == "track ip-routing" {
            before
        } else {
            tracking(context).await?
        };
        let mut changes = fixture.changes().await?;

        let outcome = apply(&mut changes, context, &operation).await;

        assert!(outcome.is_err(), "{refused}: {outcome:?}");
        assert_eq!(tracking(context).await?, expected, "{refused}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn an_attachment_is_a_management_change_on_a_router_that_keys_its_ports_by_number()
-> TestResult {
    let builder = fixture::builder()?
        .show_fixture("interface", vlan_ports::listing())
        .faults(vlan_ports::faults());
    let fixture = Fixture::spawn_builder(builder, None).await?;
    assert!(
        fixture.handle().configure("interface Bridge0 vrrp group 1"),
        "the VRRP group is accepted"
    );
    run(
        &fixture,
        &plan::add_ip_routing(fixture.context(), "1", "Bridge0").await?,
    )
    .await?;

    let attach = plan::attach(fixture.context(), &VrrpTrack::new("Bridge0", 1, "1", 10)).await?;

    assert_eq!(attach.risk, Risk::Management);
    fixture.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn a_port_keyed_by_number_is_watched_by_its_own_id() -> TestResult {
    let builder = fixture::builder()?
        .show_fixture("interface", vlan_ports::listing())
        .faults(vlan_ports::faults());
    let fixture = Fixture::spawn_builder(builder, None).await?;

    run(
        &fixture,
        &plan::add_ip_routing(fixture.context(), "1", "2").await?,
    )
    .await?;

    let running = fixture.handle().running_config_text();
    assert!(
        running.contains("track ip-routing 1 interface GigabitEthernet0/2"),
        "{running}"
    );
    fixture.shutdown().await?;
    Ok(())
}
