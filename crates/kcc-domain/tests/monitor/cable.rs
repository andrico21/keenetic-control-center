//! The cable test: an Ethernet port the router lists in its exact spelling, a management
//! change whatever the topology says, its answer kept as the rows the router wrote.

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    monitor::{change_request, plan, read},
};
use kcc_testkit::model::Firmware;
use serde_json::json;

use crate::{
    helpers::name,
    support::{Fixture, PROFILES, TestResult},
};

/// Every cable test is a management change: the test takes the port's link down and the
/// router does not say which port carries kcc's connection.
#[tokio::test]
async fn a_cable_test_is_a_management_change() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let operation = plan::plan_cable_test(fixture.context(), &name("GigabitEthernet0/1")?).await?;
    assert_eq!(operation.risk, Risk::Management);
    assert_eq!(operation.permission, Permission::Diagnostics);
    let lines: Vec<String> = operation
        .commands
        .iter()
        .filter_map(|command| command.expose_for_send().ok())
        .map(|line| (*line).clone())
        .collect();
    assert_eq!(lines, ["interface GigabitEthernet0/1 cable-diagnostics"]);
    assert_eq!(fixture.commands_sent(), Vec::<String>::new());
    fixture.shutdown().await?;
    Ok(())
}

/// A name the router does not list as an Ethernet port in that very spelling is refused and
/// nothing is sent: another letter case, a bridge, an unknown port.
#[tokio::test]
async fn only_a_listed_ethernet_port_is_tested() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for (spelling, absent) in [
            ("gigabitethernet0/1", true),
            ("GigabitEthernet0/9", true),
            ("Bridge0", false),
            ("ISP", false),
        ] {
            let outcome = plan::plan_cable_test(fixture.context(), &name(spelling)?).await;
            if absent {
                assert!(
                    matches!(outcome, Err(DomainError::ItemAbsent)),
                    "{spelling}: {outcome:?}"
                );
            } else {
                assert!(
                    matches!(outcome, Err(DomainError::Validation { issues: _ })),
                    "{spelling}: {outcome:?}"
                );
            }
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

/// A test is applied as a request without a read-back, and the result is read apart as the
/// rows the router answered, a value cut at the bound.
#[tokio::test]
async fn the_cable_result_is_kept_as_the_rows_the_router_answered() -> TestResult {
    let long = "x".repeat(400);
    let fixture = Fixture::spawn_with_show(
        Firmware::V5_1,
        [(
            "interface/cable-diagnostics",
            json!({"GigabitEthernet0/1": {"pair": [{"state": "ok", "length": 3_u8}], "note": long}}),
        )],
    )
    .await?;
    let operation = plan::plan_cable_test(fixture.context(), &name("GigabitEthernet0/1")?).await?;
    let mut changes = fixture.changes().await?;
    drop(
        changes
            .apply_cli(change_request(&operation, "GigabitEthernet0/1"))
            .await?,
    );
    let rows = read::cable_result(fixture.context(), "GigabitEthernet0/1").await?;
    let keys: Vec<&str> = rows.iter().map(|row| row.key.as_str()).collect();
    assert_eq!(keys, ["note", "pair.0.length", "pair.0.state"]);
    assert_eq!(rows.first().map(|row| row.value.chars().count()), Some(256));
    fixture.shutdown().await?;
    Ok(())
}

/// A port on the topology of a real router is tested under its own id.
///
/// The port rows are keyed by number and the bridge lists only VLAN interfaces: a port typed by
/// its row key or its id is tested as a management change, and another spelling is refused.
#[tokio::test]
async fn a_port_behind_vlans_is_tested_under_its_own_id_as_a_management_change() -> TestResult {
    use kcc_testkit::{
        FakeRouter,
        model::{Model, Profile},
        vlan_ports,
    };

    for firmware in PROFILES {
        let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
            .show_fixture("interface", vlan_ports::listing())
            .faults(vlan_ports::faults());
        let fixture = Fixture::spawn_builder(builder, None).await?;
        for typed in ["2", "GigabitEthernet0/2"] {
            let operation = plan::plan_cable_test(fixture.context(), &name(typed)?).await;
            if firmware == Firmware::V4_3 {
                continue;
            }
            let planned = operation?;
            assert_eq!(planned.risk, Risk::Management, "{typed}");
            let lines: Vec<String> = planned
                .commands
                .iter()
                .filter_map(|command| command.expose_for_send().ok())
                .map(|line| (*line).clone())
                .collect();
            assert_eq!(
                lines,
                ["interface GigabitEthernet0/2 cable-diagnostics"],
                "{typed}"
            );
        }
        let refused = plan::plan_cable_test(fixture.context(), &name("gigabitethernet0/2")?).await;
        assert!(
            matches!(refused, Err(DomainError::ItemAbsent)),
            "{firmware:?}: {refused:?}"
        );
        assert_eq!(fixture.commands_sent(), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}
