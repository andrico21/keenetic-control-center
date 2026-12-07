//! The guards of the option planners.
//!
//! A removal matches the item it names exactly, an option names only interfaces the router
//! lists in their own spelling, a refusal sends nothing, and the last item of a kind is
//! removed and verified like any other.

use kcc_catalog::ValidationIssue;
use kcc_domain::{
    DomainError,
    segments::options::{
        self,
        model::{IgmpRole, Ipv6Mode, Ipv6Subnet, SegmentOption},
    },
};

use crate::{
    name, removals, subnet,
    support::{Fixture, PROFILES, TestResult},
};

/// Todo 44 (B3): a subnet is removed by its exact name: a prefix of it, a piece of it and its
/// other letter case name no subnet, and nothing is sent.
#[tokio::test]
async fn a_subnet_is_removed_only_by_its_exact_name() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    assert!(
        fixture
            .handle()
            .configure("ipv6 subnet MyHome10 bind Bridge1")
    );
    let router = fixture.context();

    for typed in ["MyHome", "Home", "myhome10", "MYHOME10"] {
        let refused = options::plan_option(
            router,
            &SegmentOption::RemoveIpv6Subnet { name: name(typed)? },
        )
        .await;
        assert!(
            matches!(refused, Err(DomainError::ItemAbsent)),
            "{typed}: {refused:?}"
        );
    }

    let exact = options::plan_option(
        router,
        &SegmentOption::RemoveIpv6Subnet {
            name: name("MyHome10")?,
        },
    )
    .await;
    assert!(exact.is_ok(), "{exact:?}");
    assert_eq!(fixture.commands_sent(), Vec::<String>::new());
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44 (B3): a role, a pass-through pair and a subnet's segment name only listed interfaces.
///
/// Each interface is spelled as the router lists it: a case variant, a prefix, a piece and an
/// unknown name are refused before any request.
#[tokio::test]
async fn an_option_names_only_interfaces_the_router_lists_in_their_own_spelling() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        for typed in ["bridge0", "BRIDGE0", "Bridge", "ridge0", "Bridge99"] {
            let mut subnet_on_typed = Ipv6Subnet::new(name("Home")?, name(typed)?);
            subnet_on_typed.mode = Some(Ipv6Mode::Slaac);
            let mut wanted = vec![
                SegmentOption::PppoePass {
                    wan: name("GigabitEthernet0/1")?,
                    lan: name(typed)?,
                },
                SegmentOption::PppoePass {
                    wan: name(typed)?,
                    lan: name("Bridge0")?,
                },
                SegmentOption::Ipv6Subnet(subnet_on_typed),
            ];
            for enabled in [true, false] {
                wanted.push(SegmentOption::IgmpRole {
                    interface: name(typed)?,
                    role: IgmpRole::Downstream,
                    enabled,
                });
            }
            for option in &wanted {
                let refused = options::plan_option(router, option).await;
                assert!(
                    matches!(refused, Err(DomainError::ItemAbsent)),
                    "{firmware:?} {typed}: {option:?}: {refused:?}"
                );
            }
        }
        assert_eq!(fixture.commands_sent(), Vec::<String>::new());

        let listed = [
            SegmentOption::PppoePass {
                wan: name("GigabitEthernet0/1")?,
                lan: name("Bridge0")?,
            },
            SegmentOption::Ipv6Subnet(subnet(Ipv6Mode::Slaac)?),
            SegmentOption::IgmpRole {
                interface: name("Bridge0")?,
                role: IgmpRole::Upstream,
                enabled: true,
            },
        ];
        for option in &listed {
            let accepted = options::plan_option(router, option).await;
            assert!(accepted.is_ok(), "{firmware:?}: {option:?}: {accepted:?}");
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B3): a PPPoE pass-through joins two different interfaces: the same one twice is a
/// typed refusal before any request.
#[tokio::test]
async fn a_pppoe_pass_through_needs_two_different_interfaces() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;

    let same = options::plan_option(
        fixture.context(),
        &SegmentOption::PppoePass {
            wan: name("Bridge0")?,
            lan: name("Bridge0")?,
        },
    )
    .await;

    assert!(
        matches!(&same, Err(DomainError::Validation { issues })
            if issues == &[ValidationIssue::InvalidValue { field: "lan-iface".to_owned() }]),
        "{same:?}"
    );
    assert_eq!(fixture.commands_sent(), Vec::<String>::new());
    fixture.shutdown().await?;
    Ok(())
}

/// Todo 44 (B3): the last IPv6 subnet, the last IGMP role and the last multicast DNS switch are
/// removed and verified though the router drops the node that held them.
#[tokio::test]
async fn the_last_item_of_a_kind_is_removed_and_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let mut changes = fixture.changes().await?;
        let set = [
            SegmentOption::Ipv6Subnet(subnet(Ipv6Mode::Slaac)?),
            SegmentOption::IgmpRole {
                interface: name("Bridge0")?,
                role: IgmpRole::Downstream,
                enabled: true,
            },
            SegmentOption::MdnsRelay { enabled: false },
        ];
        for option in &set {
            drop(options::apply(&mut changes, router, option).await?);
        }

        let unset = [
            SegmentOption::RemoveIpv6Subnet {
                name: name("Home")?,
            },
            SegmentOption::IgmpRole {
                interface: name("Bridge0")?,
                role: IgmpRole::Downstream,
                enabled: false,
            },
            SegmentOption::MdnsRelay { enabled: true },
        ];
        for option in &unset {
            let outcome = options::apply(&mut changes, router, option).await;
            assert!(outcome.is_ok(), "{firmware:?}: {option:?}: {outcome:?}");
        }

        assert_eq!(
            removals(&fixture),
            [
                "no ipv6 subnet Home",
                "no interface Bridge0 igmp downstream",
                "no mdns reflector disable"
            ]
        );
        let left = options::read_options(router).await?;
        assert_eq!(left.ipv6_subnets.len(), 0, "{firmware:?}");
        assert_eq!(left.igmp_roles.len(), 0, "{firmware:?}");
        assert!(!left.mdns.disabled);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A subnet is not named like a keyword of the commands that follow a subnet's name.
///
/// `no`, `bind`, `mode`, `prefix`, `length` and the other words of the catalog's `ipv6 subnet`
/// commands, in any letter case, are refused before any request; an ordinary name is accepted.
#[tokio::test]
async fn a_subnet_is_not_named_after_a_keyword_of_its_own_commands() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        for keyword in [
            "no",
            "bind",
            "mode",
            "prefix",
            "length",
            "delegate",
            "number",
            "dns-server",
            "BIND",
            "Mode",
        ] {
            let option =
                SegmentOption::Ipv6Subnet(Ipv6Subnet::new(name(keyword)?, name("Bridge0")?));
            let refused = options::plan_option(router, &option).await;
            assert!(
                matches!(&refused, Err(DomainError::Validation { issues })
                    if issues == &[ValidationIssue::InvalidValue { field: "name".to_owned() }]),
                "{firmware:?} {keyword}: {refused:?}"
            );
        }
        for ordinary in ["Home", "binding", "node"] {
            let option =
                SegmentOption::Ipv6Subnet(Ipv6Subnet::new(name(ordinary)?, name("Bridge0")?));
            let accepted = options::plan_option(router, &option).await;
            assert!(accepted.is_ok(), "{firmware:?} {ordinary}: {accepted:?}");
        }
        assert_eq!(fixture.commands_sent(), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}
