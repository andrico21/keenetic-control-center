//! The guards of the content-filter assignment of an interface.
//!
//! A removal matches the exact interface and filter it names, the last assignment is removed
//! and verified, and a filter is assigned only to an interface the router lists in its own
//! spelling.

use kcc_domain::{
    DomainError,
    dns::{self, DnsChange},
    segments::options,
};

use crate::support::{Fixture, PROFILES, TestResult};

/// Todo 44 (B3): an assignment is removed by the exact interface name and kind.
///
/// A prefix, a piece, the other letter case and the name with white space around it name no
/// assignment, for a profile and for a preset, and nothing is sent.
#[tokio::test]
async fn an_assignment_is_removed_only_by_the_exact_interface_name() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "dns-proxy filter assign interface profile Bridge10 profile-1",
            "dns-proxy filter assign interface preset Bridge20 preset-1",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let router = fixture.context();

        for (typed, listed) in [
            ("Bridge1", "Bridge10"),
            ("ridge10", "Bridge10"),
            ("bridge10", "Bridge10"),
            ("Bridge10 ", "Bridge10"),
            (" Bridge10", "Bridge10"),
            ("Bridge2", "Bridge20"),
            ("ridge20", "Bridge20"),
            ("bridge20", "Bridge20"),
            ("Bridge20\t", "Bridge20"),
            ("Bridge20\n", "Bridge20"),
        ] {
            let change = if listed == "Bridge10" {
                DnsChange::RemoveAssignInterfaceProfile {
                    interface: typed.to_owned(),
                    profile: None,
                }
            } else {
                DnsChange::RemoveAssignInterfacePreset {
                    interface: typed.to_owned(),
                    preset: None,
                }
            };
            let refused = dns::require_listed(router, &change).await;
            assert!(
                matches!(refused, Err(DomainError::DnsEntryAbsent)),
                "{firmware:?} {typed}: {refused:?}"
            );
        }

        for change in [
            DnsChange::RemoveAssignInterfaceProfile {
                interface: "Bridge10".to_owned(),
                profile: None,
            },
            DnsChange::RemoveAssignInterfacePreset {
                interface: "Bridge20".to_owned(),
                preset: None,
            },
        ] {
            drop(dns::require_listed(router, &change).await?);
        }
        assert_eq!(fixture.commands_sent(), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B3): the last assignment is removed and verified, the router's `dns-proxy` node
/// keeping no assignment afterwards.
#[tokio::test]
async fn the_only_assignment_is_removed_and_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("dns-proxy filter assign interface profile Bridge1 profile-1")
        );
        let router = fixture.context();
        let change = DnsChange::RemoveAssignInterfaceProfile {
            interface: "Bridge1".to_owned(),
            profile: None,
        };
        let mut changes = fixture.changes().await?;

        drop(dns::require_listed(router, &change).await?);
        let request = dns::change_request(&dns::plan_change(router, &change)?)?;
        let outcome = changes.apply_cli(request).await;

        assert!(outcome.is_ok(), "{firmware:?}: {outcome:?}");
        let left = options::read_options(router).await?;
        assert_eq!(left.filters.len(), 0, "{firmware:?}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B3): a content filter is assigned only to an interface the router lists.
///
/// A case variant, a prefix, a piece, an unknown name and a name with white space around it are
/// refused before any request, for a profile and for a preset, and a listed interface passes.
#[tokio::test]
async fn a_filter_is_assigned_only_to_an_interface_the_router_lists() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        for typed in [
            "bridge0",
            "BRIDGE0",
            "Bridge",
            "ridge0",
            "Bridge99",
            "Bridge0 ",
            " Bridge0",
            "Bridge0\t",
            "Bridge0\n",
        ] {
            for change in [
                DnsChange::AssignInterfaceProfile {
                    interface: typed.to_owned(),
                    profile: "profile-1".to_owned(),
                },
                DnsChange::AssignInterfacePreset {
                    interface: typed.to_owned(),
                    preset: "preset-1".to_owned(),
                },
            ] {
                let refused = dns::require_listed(router, &change).await;
                assert!(
                    matches!(refused, Err(DomainError::ItemAbsent)),
                    "{firmware:?} {typed}: {refused:?}"
                );
            }
        }
        assert_eq!(fixture.commands_sent(), Vec::<String>::new());

        let listed = DnsChange::AssignInterfaceProfile {
            interface: "Bridge0".to_owned(),
            profile: "profile-1".to_owned(),
        };
        drop(dns::require_listed(router, &listed).await?);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 44 (B3): a removal that names the filter it expects is refused when the interface has
/// another one of that kind, before anything is sent; the right name, and no name, pass.
#[tokio::test]
async fn a_removal_naming_another_filter_than_the_assigned_one_is_refused() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "dns-proxy filter assign interface profile Bridge0 profile-1",
            "dns-proxy filter assign interface preset Bridge1 preset-1",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let router = fixture.context();
        let removal = |profile: Option<&str>, preset: Option<&str>| {
            [
                DnsChange::RemoveAssignInterfaceProfile {
                    interface: "Bridge0".to_owned(),
                    profile: profile.map(str::to_owned),
                },
                DnsChange::RemoveAssignInterfacePreset {
                    interface: "Bridge1".to_owned(),
                    preset: preset.map(str::to_owned),
                },
            ]
        };

        for change in removal(Some("profile-2"), Some("preset-2")) {
            let refused = dns::require_listed(router, &change).await;
            assert!(
                matches!(refused, Err(DomainError::DnsEntryAbsent)),
                "{firmware:?}: {refused:?}"
            );
        }
        for change in removal(Some("profile-1"), Some("preset-1"))
            .into_iter()
            .chain(removal(None, None))
        {
            drop(dns::require_listed(router, &change).await?);
        }
        assert_eq!(fixture.commands_sent(), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}
