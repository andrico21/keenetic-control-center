//! The rows beside an option are read back with it.
//!
//! The other lines of its family must still be configured when the change is verified, so a
//! router that took a neighbour away with the change does not verify it.

use kcc_app::workflow::PresencePredicate;
use kcc_domain::{
    ChangeOp,
    segments::options::{
        self,
        model::{IgmpRole, Ipv6Mode, SegmentOption},
    },
};

use crate::{
    name, subnet,
    support::{Fixture, PROFILES, TestResult},
};

/// The lines the plan expects the running configuration to keep (`wanted`) or lose, each as
/// its words joined by spaces, sorted.
fn expected(plan: &ChangeOp, wanted: PresencePredicate) -> Vec<String> {
    let mut lines: Vec<String> = plan
        .verify
        .iter()
        .filter(|spec| spec.predicate == Some(wanted))
        .filter_map(|spec| spec.expected.as_array())
        .map(|words| {
            words
                .iter()
                .filter_map(|word| word.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    lines.sort();
    lines
}

/// Lesson 6: a role is planned with the roles of the other interfaces, and the other roles
/// of its own interface, as lines that must stay.
#[tokio::test]
async fn an_igmp_role_is_verified_with_the_other_roles_still_configured() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "interface Bridge1 igmp downstream",
            "interface Bridge0 igmp upstream",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let router = fixture.context();
        let role = |enabled| -> TestResult<SegmentOption> {
            Ok(SegmentOption::IgmpRole {
                interface: name("Bridge0")?,
                role: IgmpRole::Downstream,
                enabled,
            })
        };

        let set = options::plan_option(router, &role(true)?).await?;
        let off = options::plan_option(router, &role(false)?).await?;

        for plan in [&set, &off] {
            assert_eq!(
                expected(plan, PresencePredicate::ConfigCommand)
                    .into_iter()
                    .filter(|line| line.starts_with("interface"))
                    .collect::<Vec<_>>(),
                [
                    "interface Bridge0 igmp upstream",
                    "interface Bridge1 igmp downstream"
                ],
                "{firmware:?}"
            );
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 6: an IPv6 subnet's addition, in both of its changes, and its removal carry the lines
/// of the other subnets as lines that must stay, and none of its own.
#[tokio::test]
async fn an_ipv6_subnet_is_verified_with_the_other_subnets_still_configured() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    for line in [
        "ipv6 subnet Guest bind Bridge1",
        "ipv6 subnet Home bind Bridge0",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let router = fixture.context();

    let set =
        options::plan_option(router, &SegmentOption::Ipv6Subnet(subnet(Ipv6Mode::Slaac)?)).await?;
    let removal = options::plan_option(
        router,
        &SegmentOption::RemoveIpv6Subnet {
            name: name("Home")?,
        },
    )
    .await?;

    for plan in [&set, &removal] {
        let kept = expected(plan, PresencePredicate::ConfigCommand);
        assert!(
            kept.iter()
                .any(|line| line == "ipv6 subnet Guest bind Bridge1"),
            "{kept:?}"
        );
        assert!(
            !kept.iter().any(|line| line.contains("Home")),
            "the subnet's own lines are not neighbours: {kept:?}"
        );
    }
    fixture.shutdown().await?;
    Ok(())
}

/// Lesson 6: the multicast DNS switches are verified with each other.
#[tokio::test]
async fn a_multicast_dns_switch_is_verified_with_the_other_switch_still_configured() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    for line in ["mdns reflector disable", "mdns reflector enforce"] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let router = fixture.context();

    let enforce =
        options::plan_option(router, &SegmentOption::MdnsEnforce { enabled: true }).await?;
    let relay = options::plan_option(router, &SegmentOption::MdnsRelay { enabled: false }).await?;

    assert_eq!(
        expected(&enforce, PresencePredicate::ConfigCommand)
            .into_iter()
            .filter(|line| line.starts_with("mdns"))
            .collect::<Vec<_>>(),
        ["mdns reflector disable"]
    );
    assert_eq!(
        expected(&relay, PresencePredicate::ConfigCommand)
            .into_iter()
            .filter(|line| line.starts_with("mdns"))
            .collect::<Vec<_>>(),
        ["mdns reflector enforce"]
    );
    fixture.shutdown().await?;
    Ok(())
}
