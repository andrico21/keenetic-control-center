//! The refusals that keep a removal of an unlisted DNS entry or a second addition of a
//! listed one from sending anything, on every firmware line.

use kcc_domain::{
    DomainError,
    dns::{self, DnsChange},
};

use crate::{
    holding, modern, route,
    support::{PROFILES, TestResult},
    written,
};

/// Todo 32: a removal of a record, list, entry or route the router does not list is
/// refused as not listed and sends nothing; the listed ones pass.
#[tokio::test]
async fn a_removal_of_an_unlisted_entry_is_refused_unsent() -> TestResult {
    let text = ToOwned::to_owned;
    for firmware in PROFILES {
        let fixture = holding(firmware).await?;
        let mut unlisted = vec![
            DnsChange::RemoveStaticHost {
                domain: text("nas.example.invalid"),
                address: text("192.0.2.11"),
            },
            DnsChange::RemoveFqdnGroup {
                name: text("list-9"),
            },
            DnsChange::RemoveFqdnInclude {
                name: text("list-1"),
                address: text("c.example.invalid"),
            },
            DnsChange::RemoveFqdnExclude {
                name: text("list-1"),
                address: text("a.example.invalid"),
            },
        ];
        let mut listed = vec![
            DnsChange::RemoveStaticHost {
                domain: text("nas.example.invalid"),
                address: text("192.0.2.10"),
            },
            DnsChange::RemoveFqdnGroup {
                name: text("list-1"),
            },
            DnsChange::RemoveFqdnInclude {
                name: text("list-1"),
                address: text("a.example.invalid"),
            },
            DnsChange::RemoveFqdnExclude {
                name: text("list-1"),
                address: text("c.example.invalid"),
            },
        ];
        if modern(firmware) {
            unlisted.push(DnsChange::RemoveRoute {
                group: text("list-1"),
                interface: text("Wireguard1"),
            });
            listed.push(DnsChange::RemoveRoute {
                group: text("list-1"),
                interface: text("Wireguard0"),
            });
        }
        let before = written(fixture.handle());

        for change in &unlisted {
            let checked = dns::require_listed(fixture.context(), change).await;
            assert!(
                matches!(checked, Err(DomainError::DnsEntryAbsent)),
                "{firmware:?} {change:?}: {checked:?}"
            );
        }
        for change in &listed {
            let checked = dns::require_listed(fixture.context(), change).await;
            assert!(checked.is_ok(), "{firmware:?} {change:?}: {checked:?}");
        }

        assert_eq!(written(fixture.handle()), before, "nothing sent");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 32: a domain list or a route through an interface the router already lists is
/// refused as existing; another name or interface passes.
#[tokio::test]
async fn a_second_addition_of_a_listed_list_or_route_is_refused() -> TestResult {
    for firmware in PROFILES {
        let fixture = holding(firmware).await?;
        let mut through_gateway = route("list-1", "Wireguard0");
        through_gateway.gateway = Some("198.51.100.2".to_owned());
        let mut existing = vec![DnsChange::FqdnGroup {
            name: "list-1".to_owned(),
        }];
        let mut fresh = vec![DnsChange::FqdnGroup {
            name: "list-2".to_owned(),
        }];
        if modern(firmware) {
            existing.push(DnsChange::Route(route("list-1", "Wireguard0")));
            existing.push(DnsChange::Route(through_gateway));
            fresh.push(DnsChange::Route(route("list-1", "Wireguard1")));
        }

        for change in &existing {
            let checked = dns::require_listed(fixture.context(), change).await;
            assert!(
                matches!(checked, Err(DomainError::DnsEntryExists)),
                "{firmware:?} {change:?}: {checked:?}"
            );
        }
        for change in &fresh {
            let checked = dns::require_listed(fixture.context(), change).await;
            assert!(checked.is_ok(), "{firmware:?} {change:?}: {checked:?}");
        }
        fixture.shutdown().await?;
    }
    Ok(())
}
