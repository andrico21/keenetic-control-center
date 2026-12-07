//! The management risk of a speed limit, on the topology of a real router.
//!
//! The port rows of `show interface` are keyed by number and the bridge that carries kcc's
//! connection lists only VLAN interfaces, so nothing in the topology places a port: a limit
//! is planned for a bridge, which is a segment, and the risk is the bridge's own.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::{
    ChangeOp,
    traffic_shape::{self, model::SegmentLimit},
};
use kcc_rci::ObjectName;
use kcc_testkit::{
    FakeRouter,
    model::{Firmware, Model, Profile},
    vlan_ports,
};
use serde_json::json;

use crate::{
    limit,
    support::{Fixture, PROFILES, TestResult},
};

/// The bridge kcc does not reach the router through.
const OTHER: &str = "Bridge7";

/// A KN-1811 on `firmware` whose ports sit behind VLANs and are keyed by number, with a second
/// bridge on another network than the one kcc connects through.
async fn behind_vlans(firmware: Firmware) -> TestResult<Fixture> {
    let mut listing = vlan_ports::listing();
    if let Some(rows) = listing.as_object_mut() {
        drop(rows.insert(
            OTHER.to_owned(),
            json!({
                "id": OTHER,
                "interface-name": "Guest",
                "type": "Bridge",
                "link": "up",
                "state": "up",
                "address": "198.51.100.1",
                "mask": "255.255.255.0",
            }),
        ));
    }
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
        .show_fixture("interface", listing)
        .faults(vlan_ports::faults());
    Fixture::spawn_builder(builder, None).await
}

/// The limit of `name` planned as a set.
async fn set(router: &kcc_domain::RouterCtx, name: &str) -> TestResult<ChangeOp> {
    let segment = SegmentLimit::new(name.parse()?, limit(4000)?);
    Ok(traffic_shape::plan_segment(router, &segment).await?)
}

/// Lesson 5: a limit on the bridge that carries kcc's connection is a management change.
///
/// One on another bridge is a plain write, and the topology that lists a VLAN in the bridge and
/// no port does not make either of them cheaper.
#[tokio::test]
async fn a_segment_limit_takes_the_management_risk_of_its_bridge() -> TestResult {
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        let router = fixture.context();

        let reaching = set(router, "Bridge0").await?;
        let other = set(router, OTHER).await?;

        assert_eq!(
            [reaching.risk, other.risk],
            [Risk::Management, Risk::Write],
            "{firmware:?}"
        );
        assert_eq!(
            (reaching.permission, other.permission),
            (Permission::Write, Permission::Write)
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A router that cannot say which interface carries kcc's connection fails closed.
///
/// Every segment limit, set or removed, is a management change.
#[tokio::test]
async fn a_router_that_cannot_place_kccs_connection_fails_closed() -> TestResult {
    let fixture = Fixture::spawn_unreached(PROFILES[1]).await?;
    assert!(
        fixture
            .handle()
            .configure("interface Bridge0 traffic-shape rate 4000")
    );
    let router = fixture.context();
    let bridge: ObjectName = "Bridge0".parse()?;

    let setting = set(router, "Bridge0").await?;
    let removal = traffic_shape::plan_remove_segment(router, &bridge).await?;

    assert_eq!([setting.risk, removal.risk], [Risk::Management; 2]);
    fixture.shutdown().await?;
    Ok(())
}

/// Lesson 5: removing a segment's limit takes the risk of the bridge as setting it does.
///
/// A limit left on a port or on an interface the router no longer lists is removed as a
/// management change, whichever topology the router has.
#[tokio::test]
async fn removing_a_segment_limit_takes_the_management_risk_of_its_interface() -> TestResult {
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        for line in [
            "interface Bridge0 traffic-shape rate 4000",
            "interface Bridge7 traffic-shape rate 4000",
            "interface GigabitEthernet0/5 traffic-shape rate 4000",
            "interface Bridge9 traffic-shape rate 4000",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let router = fixture.context();
        let mut risks = Vec::new();
        for name in ["Bridge0", OTHER, "GigabitEthernet0/5", "Bridge9"] {
            let plan = traffic_shape::plan_remove_segment(router, &name.parse()?).await?;
            assert_eq!(plan.permission, Permission::Write, "{name}");
            risks.push(plan.risk);
        }
        assert_eq!(
            risks,
            [
                Risk::Management,
                Risk::Write,
                Risk::Management,
                Risk::Management
            ],
            "{firmware:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Owner question 1: setting the limit of every unregistered client is a management change.
///
/// It is confirmed and run under the recovery timer; removing it stays a plain write, and a
/// client's limit stays a plain write.
#[tokio::test]
async fn the_unregistered_limit_is_a_management_change_to_set_and_a_plain_write_to_remove()
-> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    assert!(
        fixture
            .handle()
            .configure("ip traffic-shape unknown-host rate 4000")
    );
    let router = fixture.context();

    let setting = traffic_shape::plan_unregistered(router, &limit(4000)?).await?;
    let removal = traffic_shape::plan_remove_unregistered(router).await?;
    let client =
        traffic_shape::plan_client(router, "02:00:00:00:44:01".parse()?, &limit(4000)?).await?;

    assert_eq!(
        [setting.risk, removal.risk, client.risk],
        [Risk::Management, Risk::Write, Risk::Write]
    );
    for plan in [&setting, &removal, &client] {
        assert_eq!(plan.permission, Permission::Write);
    }
    fixture.shutdown().await?;
    Ok(())
}
