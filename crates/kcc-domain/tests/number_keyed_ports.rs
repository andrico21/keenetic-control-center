//! The planners that name an interface, on the topology of a real router.
//!
//! The port rows of `show interface` are keyed by number and named in `id`, and the bridge
//! that carries kcc's connection lists only VLAN interfaces. A name typed as a row key must
//! reach the router as the row's own id, and a port is never a segment.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_catalog::{Risk, ValidationIssue};
use kcc_domain::{
    ChangeOp, DomainError,
    dns::{self, DnsChange},
    segments::options::{
        self,
        model::{IgmpRole, Ipv6Mode, Ipv6Subnet, SegmentOption},
    },
    traffic_shape::{
        self,
        model::{SegmentLimit, Shape, SpeedLimit},
    },
};
use kcc_rci::ObjectName;
use kcc_testkit::{
    FakeRouter,
    model::{Firmware, Model, Profile},
    vlan_ports,
};

use crate::support::{Fixture, PROFILES, TestResult};

/// A KN-1811 on `firmware` whose ports sit behind VLANs and are keyed by number.
async fn behind_vlans(firmware: Firmware) -> TestResult<Fixture> {
    let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
        .show_fixture("interface", vlan_ports::listing())
        .faults(vlan_ports::faults());
    Fixture::spawn_builder(builder, None).await
}

/// `text` as an object name.
fn named(text: &str) -> TestResult<ObjectName> {
    Ok(text.parse()?)
}

/// The lines a plan sends, in order.
fn lines(plan: &ChangeOp) -> TestResult<Vec<String>> {
    plan.commands
        .iter()
        .map(|command| Ok(command.expose_for_send()?.to_string()))
        .collect()
}

/// The first line a plan sends.
fn first(plan: &ChangeOp) -> TestResult<String> {
    lines(plan)?
        .into_iter()
        .next()
        .ok_or_else(|| "the plan holds no command".into())
}

/// Lesson 3: an IGMP role, a PPPoE pair and a subnet's segment typed as the number a port row
/// is keyed by are sent under the port's own id, the same line as when the id is typed.
#[tokio::test]
async fn an_option_typed_by_the_row_key_of_a_port_is_sent_under_the_ports_own_id() -> TestResult {
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        let router = fixture.context();
        for (typed, id) in [("2", "GigabitEthernet0/2"), ("0", "GigabitEthernet0/0")] {
            let mut spelled = Vec::new();
            for spelling in [typed, id] {
                let role = SegmentOption::IgmpRole {
                    interface: named(spelling)?,
                    role: IgmpRole::Upstream,
                    enabled: true,
                };
                let pair = SegmentOption::PppoePass {
                    wan: named(spelling)?,
                    lan: named("Bridge0")?,
                };
                let mut bound = Ipv6Subnet::new(named("Home")?, named(spelling)?);
                bound.mode = Some(Ipv6Mode::Slaac);
                let mut lines_sent = Vec::new();
                for option in [role, pair, SegmentOption::Ipv6Subnet(bound)] {
                    let plan = options::plan_option(router, &option).await?;
                    lines_sent.extend(lines(&plan)?);
                }
                spelled.push(lines_sent);
            }
            let [by_key, by_id] = spelled.as_slice() else {
                return Err("both spellings were planned".into());
            };
            assert_eq!(by_key, by_id, "{firmware:?} {typed}");
            let joined = by_key.join("\n");
            assert!(
                joined.contains(&format!("interface {id} igmp upstream"))
                    && joined.contains(&format!("pppoe pass through {id} Bridge0"))
                    && joined.contains(&format!("ipv6 subnet Home bind {id}")),
                "{firmware:?} {typed}: {joined}"
            );
        }
        for unlisted in ["6", "17"] {
            let refused = options::plan_option(
                router,
                &SegmentOption::IgmpRole {
                    interface: named(unlisted)?,
                    role: IgmpRole::Upstream,
                    enabled: true,
                },
            )
            .await;
            assert!(
                matches!(refused, Err(DomainError::ItemAbsent)),
                "{firmware:?} {unlisted}: {refused:?}"
            );
        }
        assert_eq!(fixture.commands_sent(), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 3: a content filter assigned to a port by its row key is sent under the port's id.
#[tokio::test]
async fn a_filter_assigned_by_the_row_key_of_a_port_is_sent_under_the_ports_own_id() -> TestResult {
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        let router = fixture.context();
        let change = DnsChange::AssignInterfaceProfile {
            interface: "2".to_owned(),
            profile: "profile-1".to_owned(),
        };
        let spelled = dns::require_listed(router, &change).await?;
        let plan = dns::plan_change(router, &spelled)?;
        assert_eq!(
            first(&plan)?,
            "dns-proxy filter assign interface profile GigabitEthernet0/2 profile-1",
            "{firmware:?}"
        );
        assert_eq!(fixture.commands_sent(), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 3 and 5: a segment limit is for a segment (a bridge), never for a port, whichever
/// way the port is named; nothing is sent.
#[tokio::test]
async fn a_segment_limit_is_refused_for_a_port_however_it_is_named() -> TestResult {
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        let router = fixture.context();
        for typed in ["2", "GigabitEthernet0/2"] {
            let limit = SegmentLimit::new(named(typed)?, Shape::new(SpeedLimit::new(4000)?));
            let refused = traffic_shape::plan_segment(router, &limit).await;
            assert!(
                matches!(&refused, Err(DomainError::Validation { issues })
                    if issues == &[ValidationIssue::InvalidValue { field: "interface".to_owned() }]),
                "{firmware:?} {typed}: {refused:?}"
            );
        }
        assert_eq!(fixture.commands_sent(), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 5: a limit that is left on a port is removed under the port's own id, and as a
/// management change: kcc cannot tell that the port does not carry its connection.
///
/// Port 5 is in no bridge by either source (the running configuration of the fake lists ports
/// 1 to 4 in `Bridge0`), so the verdict of the detector alone would read it as another
/// interface; only the floor makes it a management change.
#[tokio::test]
async fn a_limit_left_on_a_port_is_removed_under_its_id_as_a_management_change() -> TestResult {
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("interface GigabitEthernet0/5 traffic-shape rate 4000")
        );
        let router = fixture.context();
        for typed in ["5", "GigabitEthernet0/5"] {
            let plan = traffic_shape::plan_remove_segment(router, &named(typed)?).await?;
            assert_eq!(
                first(&plan)?,
                "no interface GigabitEthernet0/5 traffic-shape",
                "{firmware:?} {typed}"
            );
            assert_eq!(plan.risk, Risk::Management, "{firmware:?} {typed}");
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 3: a bridge is limited under the id its row carries, whatever key the router lists it
/// under, and the verdict is the one of that bridge.
#[tokio::test]
async fn a_bridge_typed_by_its_row_key_is_limited_under_its_own_id() -> TestResult {
    for firmware in PROFILES {
        let mut listing = vlan_ports::listing();
        if let Some(rows) = listing.as_object_mut() {
            drop(rows.insert(
                "segment-7".to_owned(),
                serde_json::json!({
                    "id": "Bridge7",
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
        let fixture = Fixture::spawn_builder(builder, None).await?;
        let segment = SegmentLimit::new(named("segment-7")?, Shape::new(SpeedLimit::new(4000)?));

        let plan = traffic_shape::plan_segment(fixture.context(), &segment).await?;

        assert_eq!(
            first(&plan)?,
            "interface Bridge7 traffic-shape rate 4000",
            "{firmware:?}"
        );
        assert_eq!(fixture.commands_sent(), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}
