//! The IPv6 subnets and the exact-row read-back of a role and a subnet.

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_catalog::{Risk, ValidationIssue};
use kcc_domain::{
    DomainError,
    segments::{
        self,
        options::{
            self,
            error::OptionError,
            model::{IgmpRole, IgmpVersion, Ipv6Mode, SegmentOption},
        },
    },
};
use kcc_testkit::FaultInjection;
use serde_json::json;

use crate::{
    lines_of, name, removals, subnet,
    support::{Fixture, PROFILES, TestResult},
};

/// Whether `outcome` is a change whose read-back the router failed: the workflow's own
/// verification error, or the one that ended an IPv6 subnet addition the router never kept or
/// that was removed again.
fn verification_failed<T>(outcome: &Result<T, OptionError>) -> bool {
    let failed =
        |source: &WorkflowError| matches!(source, WorkflowError::VerificationFailed { field: _ });
    match outcome {
        Err(OptionError::Workflow(source)) => failed(source),
        Err(
            OptionError::NotCreated { name: _, source } | OptionError::Removed { name: _, source },
        ) => failed(source),
        Ok(_) | Err(_) => false,
    }
}

/// Todo 44 (B3): an IPv6 subnet is created with its members, changed in place and removed by
/// its name, a second subnet staying as it was.
#[tokio::test]
async fn an_ipv6_subnet_is_created_changed_and_removed_by_its_name() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(fixture.handle().configure("ipv6 subnet Guest"));
        assert!(fixture.handle().configure("ipv6 subnet Guest bind Bridge1"));
        let router = fixture.context();
        let mut changes = fixture.changes().await?;
        let created = SegmentOption::Ipv6Subnet(subnet(Ipv6Mode::Slaac)?);
        drop(options::apply(&mut changes, router, &created).await?);
        let switched = SegmentOption::Ipv6Subnet(subnet(Ipv6Mode::Dhcp)?);
        drop(options::apply(&mut changes, router, &switched).await?);

        let rows = options::read_options(router).await?.ipv6_subnets;
        let listed: Vec<_> = rows
            .iter()
            .map(|row| {
                (
                    row.name.as_str(),
                    row.bind.as_deref(),
                    row.mode.as_deref(),
                    row.prefix.length,
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                ("Guest", Some("Bridge1"), None, None),
                ("Home", Some("Bridge0"), Some("dhcp"), Some(64))
            ],
            "{firmware:?}"
        );

        let gone = SegmentOption::RemoveIpv6Subnet {
            name: name("Home")?,
        };
        drop(options::apply(&mut changes, router, &gone).await?);

        assert_eq!(removals(&fixture), ["no ipv6 subnet Home"]);
        assert_eq!(
            lines_of(&fixture.handle().running_config_text(), &["ipv6"]),
            ["ipv6 subnet Guest", "bind Bridge1"]
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B3): removing a subnet the router does not list is refused before anything is sent,
/// and a prefix length outside 1 to 128 is refused as a typed error, 1 and 128 being accepted.
#[tokio::test]
async fn an_unlisted_subnet_and_a_bad_prefix_length_are_refused_before_anything_is_sent()
-> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    assert!(fixture.handle().configure("ipv6 subnet Guest bind Bridge1"));
    let router = fixture.context();
    let before = fixture.handle().request_log().len();

    let absent = options::plan_option(
        router,
        &SegmentOption::RemoveIpv6Subnet {
            name: name("Home")?,
        },
    )
    .await;
    assert!(matches!(absent, Err(DomainError::ItemAbsent)), "{absent:?}");
    assert_eq!(removals(&fixture), Vec::<String>::new());

    let mut wide = subnet(Ipv6Mode::Slaac)?;
    for length in [0, 129] {
        wide.prefix_length = Some(length);
        let refused = options::plan_option(router, &SegmentOption::Ipv6Subnet(wide.clone())).await;
        assert!(
            matches!(&refused, Err(DomainError::Validation { issues })
                if issues == &[ValidationIssue::InvalidValue { field: "length".to_owned() }]),
            "{length}: {refused:?}"
        );
    }
    for length in [1, 128] {
        wide.prefix_length = Some(length);
        let accepted = options::plan_option(router, &SegmentOption::Ipv6Subnet(wide.clone())).await;
        assert!(accepted.is_ok(), "{length}: {accepted:?}");
    }
    let commands: usize = fixture
        .handle()
        .request_log()
        .iter()
        .skip(before)
        .map(|record| record.commands().flatten().count())
        .sum();
    assert_eq!(commands, 0, "planning sent no line");
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44 (B3): a router that acknowledges a subnet and keeps nothing fails its read-back, also
/// while a neighbour subnet with the same bind and mode is listed.
#[tokio::test]
async fn a_neighbour_subnet_with_the_same_members_never_verifies_the_written_one() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        for line in [
            "ipv6 subnet Guest",
            "ipv6 subnet Guest bind Bridge0",
            "ipv6 subnet Guest mode slaac",
            "ipv6 subnet Guest prefix length 64",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let mut changes = fixture.changes().await?;
        let added = SegmentOption::Ipv6Subnet(subnet(Ipv6Mode::Slaac)?);

        let outcome = options::apply(&mut changes, fixture.context(), &added).await;

        assert!(verification_failed(&outcome), "{firmware:?}: {outcome:?}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B3): every option is planned at ordinary risk and needs `Write`, and the registry
/// lists each as a write needing `Write`, so the three front ends gate it alike.
#[tokio::test]
async fn every_option_is_a_write_class_change_in_the_registry_and_in_its_plan() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    let router = fixture.context();
    let all = [
        SegmentOption::MdnsRelay { enabled: false },
        SegmentOption::MdnsEnforce { enabled: true },
        SegmentOption::IgmpFastLeave { enabled: true },
        SegmentOption::IgmpForce(Some(IgmpVersion::V1)),
        SegmentOption::IgmpRole {
            interface: name("Bridge0")?,
            role: IgmpRole::Fork,
            enabled: true,
        },
        SegmentOption::PppoePass {
            wan: name("GigabitEthernet0/1")?,
            lan: name("Bridge0")?,
        },
        SegmentOption::Ipv6Subnet(subnet(Ipv6Mode::Slaac)?),
    ];
    for option in &all {
        let plan = options::plan_option(router, option).await?;
        assert_eq!(
            (plan.risk, plan.permission),
            (Risk::Write, Permission::Write),
            "{option:?}"
        );
    }
    for operation in [
        "mdns",
        "igmp_proxy",
        "igmp_role",
        "pppoe_pass",
        "ipv6_subnet",
        "speed_limit",
    ] {
        let found = segments::DESCRIPTOR
            .write_ops
            .iter()
            .find(|registered| registered.name == operation);
        assert_eq!(
            found.map(|registered| registered.permission),
            Some(Permission::Write),
            "{operation}"
        );
    }
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44 (B3): an IGMP role and an IPv6 subnet are read back from their own row of `show rc`.
///
/// The row is found by the interface and by the subnet's name, apart from the running
/// configuration: a router that applied the line but lists the same members only for a
/// neighbour fails the read-back.
#[tokio::test]
async fn a_role_and_a_subnet_are_read_back_from_their_own_row() -> TestResult {
    let role = SegmentOption::IgmpRole {
        interface: name("Bridge0")?,
        role: IgmpRole::Downstream,
        enabled: true,
    };
    let subnet_option = SegmentOption::Ipv6Subnet(subnet(Ipv6Mode::Slaac)?);
    let neighbours = FaultInjection::default()
        .rc_override("/interface", json!({"Bridge1": {"igmp": {"downstream": true}}}))
        .rc_override(
            "/ipv6/subnet",
            json!({"Guest": {"bind": "Bridge0", "mode": {"slaac": true}, "prefix": {"length": 64_u32}}}),
        );
    let fixture = Fixture::spawn_with_faults(PROFILES[1], neighbours).await?;

    for option in [role, subnet_option] {
        let mut changes = fixture.changes().await?;

        let outcome = options::apply(&mut changes, fixture.context(), &option).await;

        assert!(verification_failed(&outcome), "{option:?}: {outcome:?}");
    }
    let sent = fixture.commands_sent();
    for line in [
        "interface Bridge0 igmp downstream",
        "ipv6 subnet Home mode slaac",
    ] {
        assert!(
            sent.iter().any(|found| found == line),
            "{line}: the line was sent and applied, only the read-back differs: {sent:?}"
        );
    }
    assert_eq!(
        removals(&fixture),
        ["no ipv6 subnet Home"],
        "the subnet the read-back did not show is removed again, the role is not"
    );
    fixture.shutdown().await?;
    Ok(())
}
