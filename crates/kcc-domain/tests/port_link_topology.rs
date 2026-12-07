//! Port link settings on the topology of a real router.
//!
//! The port rows are keyed by number and named in `id`, and the bridge that carries kcc's
//! connection lists only VLAN interfaces, so nothing in the topology places a port. The
//! committed fixtures include their ports directly and hide all of it.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    interfaces::port_link::{self, Duplex, Kind, Setting, Speed},
};
use kcc_rci::ObjectName;
use kcc_testkit::{
    FakeRouter,
    model::{Firmware, Model, Profile},
    vlan_ports,
};
use serde_json::Value;

use crate::support::{Fixture, PROFILES, TestResult};

/// A KN-1811 on `firmware` whose ports sit behind VLANs, listing `rows` of them.
async fn listing_rows(firmware: Firmware, rows: Value) -> TestResult<Fixture> {
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
        .show_fixture("interface", rows)
        .faults(vlan_ports::faults());
    Fixture::spawn_builder(builder, None).await
}

/// A KN-1811 on `firmware` whose ports sit behind VLANs.
async fn behind_vlans(firmware: Firmware) -> TestResult<Fixture> {
    listing_rows(firmware, vlan_ports::listing()).await
}

/// The interface `name`.
fn named(name: &str) -> TestResult<ObjectName> {
    Ok(ObjectName::try_from(name.to_owned())?)
}

/// The line the first command of a plan sends.
fn line(plan: &kcc_domain::ChangeOp) -> TestResult<String> {
    let command = plan.commands.first().ok_or("the plan holds no command")?;
    Ok(command.expose_for_send()?.to_string())
}

/// Every link change of a port is a management change, whatever the topology says about it.
///
/// Its bridge lists a VLAN and never the port, so a change that could cut kcc off must not
/// fall back to a plain write (no confirmation, no recovery timer).
#[tokio::test]
async fn every_link_change_is_a_management_change_when_the_bridge_lists_only_vlans() -> TestResult {
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        let router = fixture.context();
        let port = named("GigabitEthernet0/2")?;
        let grouped = named("GigabitEthernet0/1")?;

        for setting in [
            Setting::Speed(Speed::Mbit100),
            Setting::Duplex(Duplex::Full),
            Setting::FlowControl,
        ] {
            let plan = port_link::plan(router, &port, setting).await?;
            assert_eq!(plan.risk, Risk::Management, "{setting:?}");
        }
        let plan = port_link::plan(router, &grouped, Setting::Aggregation).await?;
        assert_eq!(plan.risk, Risk::Management, "aggregation");

        for configured in [
            "interface GigabitEthernet0/2 speed 100",
            "interface GigabitEthernet0/2 duplex full",
            "interface GigabitEthernet0/2 flowcontrol on",
            "interface GigabitEthernet0/1 switchport link-group",
        ] {
            assert!(fixture.handle().configure(configured), "{configured}");
        }
        for (name, kind) in [
            (&port, Kind::Speed),
            (&port, Kind::Duplex),
            (&port, Kind::FlowControl),
            (&grouped, Kind::Aggregation),
        ] {
            let reset = port_link::plan_reset(router, name, kind).await?;
            assert_eq!(reset.risk, Risk::Management, "reset of {kind:?}");
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A port is found by the number its row is keyed by or by the name in its `id`, and both
/// spellings send the same line, which names the port as the router does.
#[tokio::test]
async fn a_port_is_named_by_its_key_or_by_its_id() -> TestResult {
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        let router = fixture.context();

        let mut lines = Vec::new();
        let mut checks = Vec::new();
        for spelling in ["2", "GigabitEthernet0/2"] {
            let plan =
                port_link::plan(router, &named(spelling)?, Setting::Speed(Speed::Mbit100)).await?;
            lines.push(line(&plan)?);
            checks.push(
                plan.verify
                    .iter()
                    .map(|spec| spec.expected.to_string())
                    .collect::<Vec<_>>(),
            );
        }

        assert_eq!(
            lines,
            [
                "interface GigabitEthernet0/2 speed 100",
                "interface GigabitEthernet0/2 speed 100"
            ]
        );
        assert_eq!(checks.first(), checks.get(1));
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The old line of the port a change targets is not a neighbour that must stay: a change named
/// by the port's key reads back, and keeps only the other ports' lines.
#[tokio::test]
async fn a_change_named_by_the_key_reads_back_and_keeps_only_the_other_ports() -> TestResult {
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        let router = fixture.context();
        for configured in [
            "interface GigabitEthernet0/2 speed 1000",
            "interface GigabitEthernet0/1 duplex full",
        ] {
            assert!(fixture.handle().configure(configured), "{configured}");
        }
        let key = named("2")?;
        let mut changes = fixture.changes().await?;

        let plan = port_link::plan(router, &key, Setting::Speed(Speed::Mbit100)).await?;

        assert_eq!(
            plan.verify
                .iter()
                .map(|spec| spec.expected.to_string())
                .collect::<Vec<_>>(),
            [
                r#"["interface","GigabitEthernet0/2","speed","100"]"#,
                r#"["interface","GigabitEthernet0/1","duplex","full"]"#
            ],
            "the port's own old line is replaced, the other port's line stays"
        );
        drop(changes.apply_cli(port_link::request(&key, &plan)?).await?);
        assert!(fixture.handle().running_config_text().contains("speed 100"));
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A return to the default finds the port by its key as it does by its id.
#[tokio::test]
async fn a_return_to_the_default_is_found_by_the_key() -> TestResult {
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        let router = fixture.context();
        assert!(
            fixture
                .handle()
                .configure("interface GigabitEthernet0/2 speed 100")
        );

        let reset = port_link::plan_reset(router, &named("2")?, Kind::Speed).await?;

        assert_eq!(line(&reset)?, "no interface GigabitEthernet0/2 speed");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The rows of a `show interface` listing.
fn rows_of(listing: &mut Value) -> TestResult<&mut serde_json::Map<String, Value>> {
    Ok(listing.as_object_mut().ok_or("the listing is an object")?)
}

/// A name that two rows answer to (one `id` under two keys, or a key that is another row's
/// `id`) names no port: the router's answer is inconsistent, so nothing is planned for either.
#[tokio::test]
async fn a_name_that_two_rows_answer_to_is_refused_unplanned() -> TestResult {
    for firmware in PROFILES {
        let mut same_id_twice = vlan_ports::listing();
        let mut key_is_other_id = vlan_ports::listing();
        let second = same_id_twice.get("2").cloned().ok_or("port 2 is listed")?;
        drop(rows_of(&mut same_id_twice)?.insert("3".to_owned(), second));
        let renamed = key_is_other_id
            .get("3")
            .cloned()
            .ok_or("port 3 is listed")?;
        drop(rows_of(&mut key_is_other_id)?.remove("3"));
        drop(rows_of(&mut key_is_other_id)?.insert("GigabitEthernet0/2".to_owned(), renamed));

        for listing in [same_id_twice, key_is_other_id] {
            let fixture = listing_rows(firmware, listing).await?;
            let router = fixture.context();
            let name = named("GigabitEthernet0/2")?;

            let change = port_link::plan(router, &name, Setting::Speed(Speed::Mbit100)).await;
            let reset = port_link::plan_reset(router, &name, Kind::Speed).await;

            assert!(
                matches!(change, Err(DomainError::ItemAmbiguous)),
                "{change:?} ({firmware})"
            );
            assert!(
                matches!(reset, Err(DomainError::ItemAmbiguous)),
                "{reset:?} ({firmware})"
            );
            fixture.shutdown().await?;
        }
    }
    Ok(())
}
