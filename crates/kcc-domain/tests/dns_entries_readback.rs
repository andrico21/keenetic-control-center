//! The read-backs of the DNS entry changes beyond the servers, each by the entry's key.
//!
//! A removal is verified when the collection the router returns has no row that is the
//! removed one, or no collection under the object it returned. A row kcc cannot decode,
//! or a collection in another shape, cannot show that the entry is gone: on a router that
//! ignored the removal each fails the read-back, and never reports a success. A route's
//! addition holds only for its own row.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::dns::{self, DnsChange, DnsRoute};
use kcc_testkit::{FaultInjection, model::Firmware};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// The lines the router holds before each change.
const HELD: [&str; 4] = [
    "ip host nas.example.invalid 192.0.2.10",
    "object-group fqdn list-1",
    "object-group fqdn list-1 include a.example.invalid",
    "object-group fqdn list-1 exclude c.example.invalid",
];

/// The route the 5.1 router holds as well; the 4.3 catalog has no routes by domain list.
const ROUTE: &str = "dns-proxy route object-group list-1 198.51.100.1 Wireguard0 auto reject";

/// Whether `firmware`'s catalog allows the entry and route changes.
///
/// It has `dns-proxy route object-group` and types the arguments of `object-group fqdn
/// include` as texts (the 4.3 catalog types them as the keyword `FQDN`, so it refuses any
/// domain).
fn modern(firmware: Firmware) -> bool {
    firmware == Firmware::V5_1
}

/// The removals the catalog of `firmware` has, and the `show rc` collection each is read
/// back from.
fn removals(firmware: Firmware) -> Vec<(DnsChange, &'static str)> {
    let mut found = vec![(
        DnsChange::RemoveStaticHost {
            domain: "nas.example.invalid".to_owned(),
            address: "192.0.2.10".to_owned(),
        },
        "/ip/host",
    )];
    if modern(firmware) {
        found.push((
            DnsChange::RemoveFqdnInclude {
                name: "list-1".to_owned(),
                address: "a.example.invalid".to_owned(),
            },
            "/object-group/fqdn/list-1/include",
        ));
        found.push((
            DnsChange::RemoveFqdnExclude {
                name: "list-1".to_owned(),
                address: "c.example.invalid".to_owned(),
            },
            "/object-group/fqdn/list-1/exclude",
        ));
        found.push((
            DnsChange::RemoveRoute {
                group: "list-1".to_owned(),
                interface: "Wireguard0".to_owned(),
            },
            "/dns-proxy/route",
        ));
    }
    found
}

/// Applies `change` on a router of `firmware` holding [`HELD`] that answers `show rc` with
/// `value` at `pointer` (none when `None`); `applies` is whether the router takes the
/// change.
async fn applied(
    firmware: Firmware,
    change: &DnsChange,
    applies: bool,
    answer: Option<(&str, Value)>,
) -> TestResult<Result<(), WorkflowError>> {
    let mut faults = FaultInjection::default();
    if let Some((pointer, value)) = answer {
        faults = faults.rc_override(pointer, value);
    }
    if !applies {
        faults = faults.silent_noop_path("parse");
    }
    let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
    for line in HELD.iter().chain(modern(firmware).then_some(&ROUTE)) {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let request = dns::change_request(&dns::plan_change(fixture.context(), change)?)?;
    let mut changes = fixture.changes().await?;
    let outcome = changes.apply_cli(request).await.map(drop);
    drop(changes);
    fixture.shutdown().await?;
    Ok(outcome)
}

/// Todo 32: a removal the router applies is verified by its key, and one it ignores fails.
#[tokio::test]
async fn a_removal_is_verified_only_when_the_router_applied_it() -> TestResult {
    for firmware in PROFILES {
        for (change, _) in removals(firmware) {
            let done = applied(firmware, &change, true, None).await?;
            let ignored = applied(firmware, &change, false, None).await?;

            assert!(done.is_ok(), "{firmware:?} {change:?}: {done:?}");
            assert!(
                matches!(ignored, Err(WorkflowError::VerificationFailed { field: _ })),
                "{firmware:?} {change:?}: {ignored:?}"
            );
        }
    }
    Ok(())
}

/// Todo 32: a whole domain list, entries and all, is verified removed only when the
/// running configuration no longer holds it: a router that ignores the removal fails.
#[tokio::test]
async fn a_list_removal_is_verified_only_when_the_router_applied_it() -> TestResult {
    let change = DnsChange::RemoveFqdnGroup {
        name: "list-1".to_owned(),
    };
    for firmware in PROFILES {
        let done = applied(firmware, &change, true, None).await?;
        let ignored = applied(firmware, &change, false, None).await?;

        assert!(done.is_ok(), "{firmware:?}: {done:?}");
        assert!(
            matches!(ignored, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {ignored:?}"
        );
    }
    Ok(())
}

/// Todo 32: beside a row it cannot decode, or over a collection in another shape, a
/// removal the router ignored fails its read-back.
#[tokio::test]
async fn a_removal_beside_rows_it_cannot_decode_fails() -> TestResult {
    let odd = |key: &str| {
        [
            json!(["planted-row"]),
            json!([{ "other": "planted-row" }]),
            json!([{ key: 7_i32 }]),
            json!([{ key: null }]),
            json!({ key: "planted-row" }),
            Value::Null,
        ]
    };
    for firmware in PROFILES {
        for (change, pointer) in removals(firmware) {
            let key = if pointer == "/dns-proxy/route" {
                "group"
            } else if pointer == "/ip/host" {
                "domain"
            } else {
                "address"
            };
            for value in odd(key) {
                let outcome =
                    applied(firmware, &change, false, Some((pointer, value.clone()))).await?;

                assert!(
                    matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                    "{firmware:?} {change:?} {pointer}={value}: {outcome:?}"
                );
            }
        }
    }
    Ok(())
}

/// Todo 32: rows of other entries never fail a removal the router applied.
#[tokio::test]
async fn rows_of_other_entries_do_not_block_an_applied_removal() -> TestResult {
    let others = [
        json!([{ "domain": "nas.example.invalid", "address": "192.0.2.11" }]),
        json!([{ "address": "b.example.invalid" }]),
        json!([{ "address": "d.example.invalid" }]),
        json!([{ "group": "list-1", "interface": "Wireguard1" }, { "group": "list-2", "interface": "Wireguard0" }]),
    ];
    for firmware in PROFILES {
        for ((change, pointer), rows) in removals(firmware).into_iter().zip(&others) {
            let outcome = applied(firmware, &change, true, Some((pointer, rows.clone()))).await?;

            assert!(
                outcome.is_ok(),
                "{firmware:?} {change:?} {pointer}={rows}: {outcome:?}"
            );
        }
    }
    Ok(())
}

/// Todo 32: a route's addition holds for its own row only: a router that ignores it
/// while holding the route without the flags, or through another gateway, fails it.
#[tokio::test]
async fn a_route_addition_holds_only_for_its_own_row() -> TestResult {
    let mut wanted = DnsRoute::new("list-2");
    wanted.interface = Some("Wireguard0".to_owned());
    wanted.gateway = Some("198.51.100.1".to_owned());
    wanted.auto = true;
    let change = DnsChange::Route(wanted);

    let done = applied(Firmware::V5_1, &change, true, None).await?;
    let mut failures = Vec::new();
    for rows in [
        json!([{ "group": "list-2", "interface": "Wireguard0", "gateway": "198.51.100.1" }]),
        json!([{ "group": "list-2", "interface": "Wireguard0", "gateway": "198.51.100.9", "auto": true }]),
        json!([{ "group": "list-2", "gateway": "198.51.100.1", "auto": true }]),
    ] {
        failures.push(
            applied(
                Firmware::V5_1,
                &change,
                false,
                Some(("/dns-proxy/route", rows)),
            )
            .await?,
        );
    }

    assert!(done.is_ok(), "{done:?}");
    for outcome in failures {
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{outcome:?}"
        );
    }
    Ok(())
}
