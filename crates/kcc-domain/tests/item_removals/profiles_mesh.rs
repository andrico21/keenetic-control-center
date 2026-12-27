//! Custom DNS filter profiles, mesh members and allowed addresses.

use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError, dns,
    dns::DnsChange,
    mesh,
    vpn_clients::{self, VpnClientChange},
};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Model, Profile},
};
use serde_json::json;

use super::removals;
use crate::support::{Fixture, PROFILES, TestResult};

/// The removal of the profile `name`.
fn profile(name: &str) -> DnsChange {
    DnsChange::RemoveFilterProfile {
        name: name.to_owned(),
    }
}

/// Todo 49: a profile is removed with its lines by one `no` line, the other profile stays, and
/// the last one can go too.
#[tokio::test]
async fn a_filter_profile_is_removed_by_its_name_and_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "dns-proxy filter profile kids",
            "dns-proxy filter profile kids description cartoons",
            "dns-proxy filter profile guests",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let mut changes = fixture.changes().await?;

        for name in ["kids", "guests"] {
            let plan = dns::listed::plan(fixture.context(), &profile(name)).await?;
            drop(changes.apply_cli(dns::change_request(&plan)?).await?);
        }

        assert_eq!(
            removals(&fixture),
            [
                "no dns-proxy filter profile kids",
                "no dns-proxy filter profile guests"
            ],
            "{firmware:?}"
        );
        assert!(
            !fixture
                .handle()
                .running_config_text()
                .contains("filter profile")
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 49: a profile the router does not list, and one a client or an interface is assigned,
/// are refused before anything is sent.
#[tokio::test]
async fn an_unlisted_or_assigned_profile_is_refused() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[0]).await?;
    for line in [
        "dns-proxy filter profile kids",
        "dns-proxy filter profile guests",
        "dns-proxy filter assign host profile 02:00:00:00:49:01 kids",
        "dns-proxy filter assign interface profile Bridge0 guests",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }

    let absent = dns::listed::plan(fixture.context(), &profile("Kids")).await;
    let by_host = dns::listed::plan(fixture.context(), &profile("kids")).await;
    let by_interface = dns::listed::plan(fixture.context(), &profile("guests")).await;

    assert!(
        matches!(absent, Err(DomainError::DnsEntryAbsent)),
        "{absent:?}"
    );
    assert!(
        matches!(by_host, Err(DomainError::FilterProfileInUse)),
        "{by_host:?}"
    );
    assert!(
        matches!(by_interface, Err(DomainError::FilterProfileInUse)),
        "{by_interface:?}"
    );
    assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
    fixture.shutdown().await
}

/// Todo 49: a profile removal the router acknowledges but does not apply is not applied.
#[tokio::test]
async fn a_profile_the_router_keeps_fails_its_removal() -> TestResult {
    let faults = FaultInjection::default().silent_noop_path("parse");
    let fixture = Fixture::spawn_with_faults(PROFILES[0], faults).await?;
    assert!(fixture.handle().configure("dns-proxy filter profile kids"));
    let mut changes = fixture.changes().await?;
    let plan = dns::listed::plan(fixture.context(), &profile("kids")).await?;

    let outcome = changes.apply_cli(dns::change_request(&plan)?).await;

    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    drop(changes);
    fixture.shutdown().await
}

/// Todo 56: a router that drops a profile's lines and still lists it has not removed it.
#[tokio::test]
async fn a_profile_the_router_still_lists_fails_its_removal() -> TestResult {
    for firmware in PROFILES {
        let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?)
            .keeps_removed_filter_profiles();
        let fixture = Fixture::spawn_builder(builder, None).await?;
        assert!(fixture.handle().configure("dns-proxy filter profile kids"));
        let mut changes = fixture.changes().await?;
        let plan = dns::listed::plan(fixture.context(), &profile("kids")).await?;

        let outcome = changes.apply_cli(dns::change_request(&plan)?).await;

        assert!(
            matches!(
                &outcome,
                Err(WorkflowError::VerificationFailed { field }) if field == "/kids"
            ),
            "{firmware:?}: {outcome:?}"
        );
        assert_eq!(removals(&fixture), ["no dns-proxy filter profile kids"]);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 56: a new profile the router's profile list does not show is not added.
#[tokio::test]
async fn a_profile_the_router_does_not_list_fails_its_addition() -> TestResult {
    let faults = FaultInjection::default().rc_override("/dns-proxy/filter/profile", json!({}));
    let fixture = Fixture::spawn_with_faults(PROFILES[0], faults).await?;
    let addition = DnsChange::FilterProfile {
        name: "kids".to_owned(),
    };
    let plan = dns::plan_change(fixture.context(), &addition)?;
    let mut changes = fixture.changes().await?;

    let outcome = changes.apply_cli(dns::change_request(&plan)?).await;

    assert!(
        matches!(
            &outcome,
            Err(WorkflowError::VerificationFailed { field }) if field == "/kids"
        ),
        "{outcome:?}"
    );
    drop(changes);
    fixture.shutdown().await
}

/// Todo 56: a new profile is added and verified, listed by name, and the last one is removed,
/// on a router that lists profiles only when asked for the list itself.
#[tokio::test]
async fn a_profile_is_added_listed_and_removed_to_none() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;
        let addition = DnsChange::FilterProfile {
            name: "kids".to_owned(),
        };

        let added = dns::plan_change(fixture.context(), &addition)?;
        drop(changes.apply_cli(dns::change_request(&added)?).await?);
        let held = dns::read_configuration(fixture.context()).await?;
        let listed = dns::profiles::custom_filters("fake", held.dns_proxy.as_ref())?;
        let plan = dns::listed::plan(fixture.context(), &profile("kids")).await?;
        drop(changes.apply_cli(dns::change_request(&plan)?).await?);

        assert_eq!(
            listed
                .iter()
                .map(|row| row.name.as_str())
                .collect::<Vec<_>>(),
            ["kids"],
            "{firmware:?}"
        );
        assert!(
            !fixture
                .handle()
                .running_config_text()
                .contains("filter profile")
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 49: a profile removal that finds another profile gone afterwards is not verified.
#[tokio::test]
async fn a_profile_removal_that_loses_another_profile_fails() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[0]).await?;
    for line in [
        "dns-proxy filter profile kids",
        "dns-proxy filter profile guests",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let plan = dns::listed::plan(fixture.context(), &profile("kids")).await?;
    assert!(
        fixture
            .handle()
            .configure("no dns-proxy filter profile guests")
    );
    let mut changes = fixture.changes().await?;

    let outcome = changes.apply_cli(dns::change_request(&plan)?).await;

    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    drop(changes);
    fixture.shutdown().await
}

/// Todo 49: a mesh member removal that finds another member gone afterwards is not verified.
#[tokio::test]
async fn a_member_removal_that_loses_another_member_fails() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[0]).await?;
    for line in ["mws acquire member-49-a", "mws acquire member-49-b"] {
        assert!(fixture.handle().configure(line), "{line}");
    }
    let plan = mesh::removal::plan_remove(fixture.context(), "member-49-a").await?;
    assert!(fixture.handle().configure("no mws member member-49-b"));
    let mut changes = fixture.changes().await?;

    let outcome = changes.apply_cli(mesh::change_request(&plan)?).await;

    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    drop(changes);
    fixture.shutdown().await
}

/// Todo 49: a mesh member is removed by its whole id under the destructive permission, the
/// other member stays, and the last one can go too.
#[tokio::test]
async fn a_mesh_member_is_removed_by_its_id_and_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in ["mws acquire member-49-a", "mws acquire member-49-b"] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let ids: Vec<String> = mesh::read_members(fixture.context())
            .await?
            .into_iter()
            .filter_map(|member| member.id)
            .collect();
        assert!(ids.len() >= 2, "{ids:?}");
        let mut changes = fixture.changes().await?;

        for id in &ids {
            let plan = mesh::removal::plan_remove(fixture.context(), id).await?;
            assert_eq!(plan.risk, Risk::Destructive);
            drop(changes.apply_cli(mesh::change_request(&plan)?).await?);
        }

        let lines: Vec<String> = ids
            .iter()
            .map(|id| format!("no mws member \"{id}\""))
            .collect();
        assert_eq!(removals(&fixture), lines, "{firmware:?}");
        assert_eq!(mesh::read_members(fixture.context()).await?.len(), 0);
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 49: a member the router does not list is refused before anything is sent, and a
/// removal it ignores is reported not applied.
#[tokio::test]
async fn an_unlisted_or_kept_mesh_member_is_not_reported_removed() -> TestResult {
    let faults = FaultInjection::default().silent_noop_path("parse");
    let fixture = Fixture::spawn_with_faults(PROFILES[0], faults).await?;
    assert!(fixture.handle().configure("mws acquire member-49-a"));

    let absent = mesh::removal::plan_remove(fixture.context(), "member-49-z").await;

    assert!(matches!(absent, Err(DomainError::ItemAbsent)), "{absent:?}");
    assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");
    let mut changes = fixture.changes().await?;
    let plan = mesh::removal::plan_remove(fixture.context(), "member-49-a").await?;
    let outcome = changes.apply_cli(mesh::change_request(&plan)?).await;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    drop(changes);
    fixture.shutdown().await
}

/// Todo 49: an allowed address the peer does not hold, also one differing only in its mask, is
/// refused before anything is sent; the one it holds is removed.
#[tokio::test]
async fn only_an_allowed_address_the_peer_holds_is_removed() -> TestResult {
    let key = format!("{}B=", "A".repeat(42));
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "interface Wireguard7".to_owned(),
            format!("interface Wireguard7 wireguard peer {key}"),
            format!("interface Wireguard7 wireguard peer {key} allow-ips 192.0.2.0 255.255.255.0"),
        ] {
            assert!(fixture.handle().configure(&line), "{line}");
        }
        let removal = |address: &str, mask: &str| VpnClientChange::WireGuardAllowedIpRemove {
            name: "Wireguard7".to_owned(),
            public_key: key.clone(),
            address: address.to_owned(),
            mask: mask.to_owned(),
        };

        for (address, mask) in [
            ("198.51.100.0", "255.255.255.0"),
            ("192.0.2.0", "255.255.255.128"),
        ] {
            let absent = vpn_clients::plan_change(fixture.context(), &removal(address, mask)).await;
            assert!(
                matches!(absent, Err(DomainError::ItemAbsent)),
                "{address} {mask}: {absent:?}"
            );
        }
        assert_eq!(removals(&fixture), Vec::<String>::new(), "nothing sent");

        let mut changes = fixture.changes().await?;
        let held = removal("192.0.2.0", "255.255.255.0");
        let plan = vpn_clients::plan_change(fixture.context(), &held).await?;
        drop(
            changes
                .apply_cli(vpn_clients::change_request(&plan)?)
                .await?,
        );
        assert_eq!(removals(&fixture).len(), 1, "{firmware:?}");
        assert!(
            !fixture
                .handle()
                .running_config_text()
                .contains("allow-ips 192.0.2.0")
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
