//! The DNS entries beyond the servers: the typed reads of the domain lists, static records
//! and routes by domain list on the shapes a real KN-1811 on 5.1.10 keeps, the lines their
//! changes send, and the refusals that keep a removal of an unlisted entry or a second
//! addition of a listed one from sending anything.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "dns_entries/checks.rs"]
mod checks;
mod support;

use kcc_domain::{
    DomainError,
    dns::{self, DnsChange, DnsConfiguration, DnsRoute, configured},
};
use kcc_testkit::{Handle, model::Firmware};
use serde_json::json;

use crate::support::{Fixture, PROFILES, TestResult};

/// The lines a router holding one list with two included and one excluded domain and one
/// record is configured with, on every firmware line.
const HELD: [&str; 5] = [
    "object-group fqdn list-1",
    "object-group fqdn list-1 include a.example.invalid",
    "object-group fqdn list-1 include b.example.invalid",
    "object-group fqdn list-1 exclude c.example.invalid",
    "ip host nas.example.invalid 192.0.2.10",
];

/// The route of the list `HELD` names, on the firmware lines whose catalog has routes by
/// domain list (5.0 and later).
const ROUTE: &str = "dns-proxy route object-group list-1 198.51.100.1 Wireguard0 auto reject";

/// Whether `firmware`'s catalog allows the entry and route changes.
///
/// It has `dns-proxy route object-group` and types the arguments of `object-group fqdn
/// include` and `exclude` as texts: the 4.3 catalog types them as the keyword `FQDN`, so it
/// refuses any domain.
pub(crate) fn modern(firmware: Firmware) -> bool {
    firmware == Firmware::V5_1
}

/// A router on `firmware` holding [`HELD`], and [`ROUTE`] where the catalog has routes.
pub(crate) async fn holding(firmware: Firmware) -> TestResult<Fixture> {
    let fixture = Fixture::spawn(firmware).await?;
    for line in HELD.iter().chain(modern(firmware).then_some(&ROUTE)) {
        assert!(fixture.handle().configure(line), "{line}");
    }
    Ok(fixture)
}

/// The parser lines `router` was sent, reads excluded.
pub(crate) fn written(router: &Handle) -> usize {
    router
        .request_log()
        .iter()
        .flat_map(|record| record.commands().collect::<Vec<_>>())
        .filter(|line| line.is_some_and(|found| !found.starts_with("show ")))
        .count()
}

/// The only line `change` sends, planned on `fixture`'s router.
fn sent_line(fixture: &Fixture, change: &DnsChange) -> TestResult<String> {
    let request = dns::change_request(&dns::plan_change(fixture.context(), change)?)?;
    let [command] = request.commands.as_slice() else {
        return Err("one command".into());
    };
    Ok(command.expose_for_send()?.as_str().to_owned())
}

/// A route of `group` through `interface`.
pub(crate) fn route(group: &str, interface: &str) -> DnsRoute {
    let mut route = DnsRoute::new(group);
    route.interface = Some(interface.to_owned());
    route
}

/// Todo 32: the captured shapes decode with every member: a list map keyed by name with
/// its description and `{address}` entries, and route rows with flags and text members.
#[test]
fn the_captured_shapes_read_every_list_and_route() -> TestResult {
    let configuration: DnsConfiguration = serde_json::from_value(json!({
        "object-group": {"fqdn": {
            "list-1": {"description": "list one", "include": [
                {"address": "a.example.invalid"}, {"address": "b.example.invalid"}]},
            "list-2": {"description": "list two", "include": [{"address": "c.example.invalid"}],
                "exclude": [{"address": "d.example.invalid"}]}
        }},
        "dns-proxy": {"route": [{"auto": true, "comment": "", "gateway": "198.51.100.1",
            "group": "list-1", "index": "00000000000000000000000000000000",
            "interface": "Wireguard0", "reject": true}]}
    }))?;

    let lists = configured::lists("test", &configuration)?;
    let routes = configured::routes("test", &configuration)?;
    let records = configured::records("test", &configuration)?;

    let read: Vec<_> = lists
        .iter()
        .map(|list| {
            (
                list.name.as_str(),
                list.description.as_deref(),
                list.include.clone(),
                list.exclude.clone(),
            )
        })
        .collect();
    assert_eq!(
        read,
        [
            (
                "list-1",
                Some("list one"),
                vec![
                    "a.example.invalid".to_owned(),
                    "b.example.invalid".to_owned()
                ],
                vec![]
            ),
            (
                "list-2",
                Some("list two"),
                vec!["c.example.invalid".to_owned()],
                vec!["d.example.invalid".to_owned()]
            ),
        ]
    );
    let through: Vec<_> = routes
        .iter()
        .map(|found| {
            (
                found.group.as_str(),
                found.interface.as_deref(),
                found.gateway.as_deref(),
                found.auto,
                found.reject,
            )
        })
        .collect();
    assert_eq!(
        through,
        [(
            "list-1",
            Some("Wireguard0"),
            Some("198.51.100.1"),
            true,
            true
        )]
    );
    assert_eq!(records, []);
    Ok(())
}

/// Todo 32: each change sends the catalog's line, its removal only the key; a firmware
/// without routes by domain list refuses the route changes.
#[tokio::test]
async fn each_change_sends_its_catalog_line() -> TestResult {
    let mut flagged = route("list-1", "Wireguard0");
    flagged.gateway = Some("198.51.100.1".to_owned());
    flagged.auto = true;
    flagged.reject = true;
    let (name, domain) = ("list-1".to_owned(), "a.example.invalid".to_owned());
    let modern_only = [
        (
            DnsChange::Route(flagged),
            "dns-proxy route object-group list-1 198.51.100.1 Wireguard0 auto reject",
        ),
        (
            DnsChange::Route(route("list-1", "Wireguard0")),
            "dns-proxy route object-group list-1 Wireguard0",
        ),
        (
            DnsChange::RemoveRoute {
                group: name.clone(),
                interface: "Wireguard0".to_owned(),
            },
            "no dns-proxy route object-group list-1 Wireguard0",
        ),
        (
            DnsChange::RemoveFqdnInclude {
                name: name.clone(),
                address: domain.clone(),
            },
            "no object-group fqdn list-1 include a.example.invalid",
        ),
        (
            DnsChange::RemoveFqdnExclude {
                name: name.clone(),
                address: domain.clone(),
            },
            "no object-group fqdn list-1 exclude a.example.invalid",
        ),
    ];
    let listed = [
        (
            DnsChange::RemoveStaticHost {
                domain,
                address: "192.0.2.10".to_owned(),
            },
            "no ip host a.example.invalid 192.0.2.10",
        ),
        (
            DnsChange::RemoveFqdnGroup { name },
            "no object-group fqdn list-1",
        ),
    ];
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for (change, line) in &listed {
            assert_eq!(sent_line(&fixture, change)?, *line, "{firmware:?}");
        }
        for (change, line) in &modern_only {
            if modern(firmware) {
                assert_eq!(sent_line(&fixture, change)?, *line, "{firmware:?}");
            } else {
                let refused = dns::plan_change(fixture.context(), change);
                assert!(
                    matches!(refused, Err(DomainError::Validation { issues: _ })),
                    "{firmware:?} {change:?}"
                );
            }
        }
        fixture.shutdown().await?;
    }
    Ok(())
}
