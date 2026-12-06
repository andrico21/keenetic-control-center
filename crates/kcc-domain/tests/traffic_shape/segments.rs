//! Speed limits beyond a client's own: every unregistered client, a segment, the rate range
//! and the registry's permission.

use kcc_app::permissions::Permission;
use kcc_catalog::{Risk, ValidationIssue};
use kcc_domain::{
    DomainError, clients,
    interfaces::ManagementVerdict,
    segments,
    traffic_shape::{
        self,
        model::{SegmentLimit, SpeedLimit},
    },
};
use kcc_rci::ObjectName;

use crate::{
    limit, limit_lines, removals,
    support::{Fixture, PROFILES, TestResult},
};

/// Todo 44 (B4): the limit of every unregistered client is set, changed and removed.
#[tokio::test]
async fn the_unregistered_client_limit_is_set_changed_and_removed() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let mut changes = fixture.changes().await?;

        for kilobits in [1000, 3000] {
            let plan = traffic_shape::plan_unregistered(router, &limit(kilobits)?)?;
            drop(traffic_shape::apply(&mut changes, &plan).await?);
        }
        assert_eq!(
            limit_lines(&fixture.handle().running_config_text()),
            ["ip traffic-shape unknown-host rate 3000"],
            "{firmware:?}"
        );
        assert_eq!(
            traffic_shape::read_shapes(router)
                .await?
                .unregistered
                .and_then(|row| row.rate),
            Some(3000)
        );

        let plan = traffic_shape::plan_remove_unregistered(router).await?;
        drop(traffic_shape::apply(&mut changes, &plan).await?);

        assert_eq!(
            limit_lines(&fixture.handle().running_config_text()),
            Vec::<String>::new()
        );
        assert_eq!(traffic_shape::read_shapes(router).await?.unregistered, None);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B4): the limit of every unregistered client takes no schedule; the refusal comes
/// before any request.
#[tokio::test]
async fn an_unregistered_client_limit_with_a_schedule_is_refused() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    let before = fixture.handle().request_log().len();
    let shape = limit(1000)?.with_schedule("night".parse()?);

    let refused = traffic_shape::plan_unregistered(fixture.context(), &shape);

    assert!(
        matches!(&refused, Err(DomainError::Validation { issues })
            if issues == &[ValidationIssue::InvalidValue { field: "schedule".to_owned() }]),
        "{refused:?}"
    );
    assert_eq!(fixture.handle().request_log().len(), before);
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44 (B4): a segment's limit is one line of its interface, read back from the
/// configuration, and its removal takes that line only.
#[tokio::test]
async fn a_segment_limit_is_set_and_removed_on_its_interface() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let mut changes = fixture.changes().await?;
        let bridge: ObjectName = "Bridge0".parse()?;
        let segment = SegmentLimit::new(
            bridge.clone(),
            limit(4000)?.with_upstream(SpeedLimit::new(500)?),
        );

        let plan =
            traffic_shape::plan_segment(router, &segment, ManagementVerdict::NotManagement).await?;
        drop(traffic_shape::apply(&mut changes, &plan).await?);

        assert_eq!(
            limit_lines(&fixture.handle().running_config_text()),
            ["traffic-shape rate 4000 asymmetric 500"],
            "{firmware:?}"
        );
        let shapes = traffic_shape::read_shapes(router).await?;
        let listed: Vec<_> = shapes
            .interfaces
            .iter()
            .map(|row| {
                (
                    row.name.as_str(),
                    row.limit.as_ref().and_then(|found| found.rate),
                )
            })
            .collect();
        assert_eq!(listed, [("Bridge0", Some(4000))]);

        let removal =
            traffic_shape::plan_remove_segment(router, &bridge, ManagementVerdict::NotManagement)
                .await?;
        drop(traffic_shape::apply(&mut changes, &removal).await?);

        assert_eq!(removals(&fixture), ["no interface Bridge0 traffic-shape"]);
        assert_eq!(
            limit_lines(&fixture.handle().running_config_text()),
            Vec::<String>::new()
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B4): a segment kcc may reach the router through is planned at management risk,
/// the others at ordinary risk, and every limit needs the `Write` permission.
#[tokio::test]
async fn a_segment_limit_takes_the_management_risk_of_its_interface() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    let router = fixture.context();
    let segment = SegmentLimit::new("Bridge0".parse()?, limit(4000)?);

    let ordinary =
        traffic_shape::plan_segment(router, &segment, ManagementVerdict::NotManagement).await?;
    let reaching =
        traffic_shape::plan_segment(router, &segment, ManagementVerdict::Management).await?;
    let unknown = traffic_shape::plan_segment(router, &segment, ManagementVerdict::Unknown).await?;
    let client = traffic_shape::plan_client(router, "02:00:00:00:44:01".parse()?, &limit(4000)?)?;
    let unregistered = traffic_shape::plan_unregistered(router, &limit(4000)?)?;

    assert_eq!(
        [
            ordinary.risk,
            reaching.risk,
            unknown.risk,
            client.risk,
            unregistered.risk
        ],
        [
            Risk::Write,
            Risk::Management,
            Risk::Management,
            Risk::Write,
            Risk::Write
        ]
    );
    for plan in [&ordinary, &reaching, &unknown, &client, &unregistered] {
        assert_eq!(plan.permission, Permission::Write);
    }
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44 (B4): a segment limit is removed by its own interface; a neighbour segment keeps its
/// limit, and an interface the router keeps no limit for is refused.
#[tokio::test]
async fn removing_one_segment_limit_leaves_the_neighbour_segment_limit() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    for line in [
        "interface Bridge0 traffic-shape rate 4000",
        "interface Bridge1 traffic-shape rate 6000",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let router = fixture.context();
    let mut changes = fixture.changes().await?;
    let first: ObjectName = "Bridge0".parse()?;
    let unlisted: ObjectName = "Bridge2".parse()?;

    let removal =
        traffic_shape::plan_remove_segment(router, &first, ManagementVerdict::NotManagement)
            .await?;
    drop(traffic_shape::apply(&mut changes, &removal).await?);
    let refused =
        traffic_shape::plan_remove_segment(router, &unlisted, ManagementVerdict::NotManagement)
            .await;

    assert_eq!(removals(&fixture), ["no interface Bridge0 traffic-shape"]);
    assert_eq!(
        limit_lines(&fixture.handle().running_config_text()),
        ["traffic-shape rate 6000"]
    );
    assert!(
        matches!(refused, Err(DomainError::ItemAbsent)),
        "{refused:?}"
    );
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44 (B4): removing a segment's limit takes the management risk of its interface, as
/// setting it does, and needs the `Write` permission.
#[tokio::test]
async fn removing_a_segment_limit_takes_the_management_risk_of_its_interface() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    assert!(
        fixture
            .handle()
            .configure("interface Bridge0 traffic-shape rate 4000")
    );
    let router = fixture.context();
    let bridge: ObjectName = "Bridge0".parse()?;

    let ordinary =
        traffic_shape::plan_remove_segment(router, &bridge, ManagementVerdict::NotManagement)
            .await?;
    let reaching =
        traffic_shape::plan_remove_segment(router, &bridge, ManagementVerdict::Management).await?;
    let unknown =
        traffic_shape::plan_remove_segment(router, &bridge, ManagementVerdict::Unknown).await?;

    assert_eq!(
        [ordinary.risk, reaching.risk, unknown.risk],
        [Risk::Write, Risk::Management, Risk::Management]
    );
    for plan in [&ordinary, &reaching, &unknown] {
        assert_eq!(plan.permission, Permission::Write);
    }
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44 (B4): a rate outside the range no router offers is refused as a typed error before
/// any request; the ends of the range are accepted.
#[tokio::test]
async fn a_rate_outside_the_range_is_refused_before_any_request() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    let before = fixture.handle().request_log().len();

    for outside in [0, SpeedLimit::MAX + 1, u32::MAX] {
        let refused = SpeedLimit::new(outside);
        assert!(
            matches!(&refused, Err(DomainError::Validation { issues })
                if issues == &[ValidationIssue::InvalidValue { field: "rate".to_owned() }]),
            "{outside}: {refused:?}"
        );
    }

    assert_eq!(SpeedLimit::new(SpeedLimit::MIN)?.kilobits_per_second(), 1);
    assert_eq!(
        SpeedLimit::new(SpeedLimit::MAX)?.kilobits_per_second(),
        SpeedLimit::MAX
    );
    assert_eq!(fixture.handle().request_log().len(), before);
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44 (B4): the registry lists each limit as a write that needs `Write`, so the Web, the
/// CLI and the MCP tools gate it by the same permission.
#[test]
fn the_registry_gates_every_limit_by_the_write_permission() {
    let clients = clients::DESCRIPTOR.write_ops;
    let segments = segments::DESCRIPTOR.write_ops;
    for (operations, name) in [
        (clients, "speed_limit"),
        (clients, "unregistered_speed_limit"),
        (segments, "speed_limit"),
    ] {
        let found = operations.iter().find(|operation| operation.name == name);
        assert_eq!(
            found.map(|operation| operation.permission),
            Some(Permission::Write),
            "{name}"
        );
    }
}
