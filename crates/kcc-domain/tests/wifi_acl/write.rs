//! The writes: listed first in the exact spelling, read back from the exact interface.

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    wifi::{
        acl::{self, AclType},
        acl_plan::{
            acl_change_request, plan_acl_add, plan_acl_clear, plan_acl_remove, plan_acl_type,
        },
    },
};
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::{
    helpers::{MANAGED, OTHER, address, configure, holds, interface, lines_received, text},
    support::{Fixture, PROFILES, TestResult},
};

/// A router with `lines` configured.
async fn with(firmware: Firmware, faults: FaultInjection, lines: &[String]) -> TestResult<Fixture> {
    let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
    configure(&fixture, lines);
    Ok(fixture)
}

/// The line that lists the client `n` on the interface `name`.
fn listed(name: &str, n: u8) -> String {
    format!("interface {name} mac access-list address {}", text(n))
}

/// An interface the router does not list as a segment or an access point, or lists in
/// another letter case, is refused as absent by every plan, and nothing is sent.
#[tokio::test]
async fn an_interface_that_is_not_listed_in_its_exact_spelling_is_refused() -> TestResult {
    for firmware in PROFILES {
        let fixture = with(firmware, FaultInjection::default(), &[listed(MANAGED, 1)]).await?;
        let router = fixture.context();
        for spelling in [
            "GigabitEthernet0/1",
            "Bridge9",
            "bridge0",
            "wifimaster0/accesspoint0",
            "ISP",
        ] {
            let name = interface(spelling)?;
            let plans = [
                plan_acl_type(router, &name, AclType::Permit)
                    .await
                    .map(drop),
                plan_acl_add(router, &name, &address(2)?).await.map(drop),
                plan_acl_remove(router, &name, &address(1)?).await.map(drop),
                plan_acl_clear(router, &name).await.map(drop),
            ];
            for refused in plans {
                assert!(
                    matches!(refused, Err(DomainError::ItemAbsent)),
                    "{firmware:?} {spelling}: {refused:?}"
                );
            }
        }
        assert_eq!(lines_received(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// An address is added under its own interface, and a neighbouring access point that holds
/// the same address does not stand in for the change when the router keeps the old state.
#[tokio::test]
async fn an_address_is_read_back_under_the_exact_interface() -> TestResult {
    for firmware in PROFILES {
        let fixture = with(firmware, FaultInjection::default(), &[listed(OTHER, 1)]).await?;
        let name = interface(MANAGED)?;
        let operation = plan_acl_add(fixture.context(), &name, &address(1)?).await?;
        let mut changes = fixture.changes().await?;

        drop(
            changes
                .apply_cli(acl_change_request(&name, &operation))
                .await?,
        );

        assert!(holds(&fixture, &listed(MANAGED, 1))?, "{firmware:?}");
        assert!(holds(&fixture, &listed(OTHER, 1))?, "{firmware:?}");
        drop(changes);
        fixture.shutdown().await?;

        let stuck = with(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
            &[listed(OTHER, 1)],
        )
        .await?;
        let stuck_add = plan_acl_add(stuck.context(), &name, &address(1)?).await?;
        let mut stuck_changes = stuck.changes().await?;
        let outcome = stuck_changes
            .apply_cli(acl_change_request(&name, &stuck_add))
            .await;
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        assert!(!holds(&stuck, &listed(MANAGED, 1))?);
        stuck.shutdown().await?;
    }
    Ok(())
}

/// An address that is listed already is refused on add, in any letter case.
#[tokio::test]
async fn an_address_that_is_listed_already_is_not_added_again() -> TestResult {
    for firmware in PROFILES {
        let upper = format!("interface {MANAGED} mac access-list address 02:00:00:00:00:0A");
        let fixture = with(firmware, FaultInjection::default(), &[upper]).await?;
        let name = interface(MANAGED)?;

        let refused = plan_acl_add(fixture.context(), &name, &address(10)?).await;

        assert!(
            matches!(refused, Err(DomainError::Validation { issues: _ })),
            "{firmware:?}: {refused:?}"
        );
        assert_eq!(lines_received(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A removal takes the address from its own interface and from no other, and sends the
/// address in the spelling the router lists it in.
#[tokio::test]
async fn a_removal_takes_only_its_own_interface_and_uses_the_routers_spelling() -> TestResult {
    for firmware in PROFILES {
        let upper = format!("interface {MANAGED} mac access-list address 02:00:00:00:00:0A");
        let fixture = with(
            firmware,
            FaultInjection::default(),
            &[upper, listed(OTHER, 10), listed(MANAGED, 1)],
        )
        .await?;
        let name = interface(MANAGED)?;
        let operation = plan_acl_remove(fixture.context(), &name, &address(10)?).await?;
        let mut changes = fixture.changes().await?;

        drop(
            changes
                .apply_cli(acl_change_request(&name, &operation))
                .await?,
        );

        assert_eq!(
            lines_received(&fixture),
            [format!(
                "no interface {MANAGED} mac access-list address 02:00:00:00:00:0A"
            )]
        );
        assert!(holds(&fixture, &listed(OTHER, 10))?, "{firmware:?}");
        assert!(holds(&fixture, &listed(MANAGED, 1))?, "{firmware:?}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The sole address is removed and verified, whatever shape the list takes when it is empty,
/// and an address that is not listed is refused as absent.
#[tokio::test]
async fn the_sole_address_is_removed_and_an_absent_one_is_refused() -> TestResult {
    for firmware in PROFILES {
        let fixture = with(firmware, FaultInjection::default(), &[listed(MANAGED, 1)]).await?;
        let name = interface(MANAGED)?;
        let absent = plan_acl_remove(fixture.context(), &name, &address(2)?).await;
        assert!(
            matches!(absent, Err(DomainError::ItemAbsent)),
            "{firmware:?}: {absent:?}"
        );
        let operation = plan_acl_remove(fixture.context(), &name, &address(1)?).await?;
        let mut changes = fixture.changes().await?;

        drop(
            changes
                .apply_cli(acl_change_request(&name, &operation))
                .await?,
        );

        let lists = acl::read(fixture.context()).await?;
        let managed = lists.iter().find(|list| list.interface == MANAGED);
        assert_eq!(
            managed.map(|list| list.addresses.len()),
            Some(0),
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A removal the router acknowledges and does not apply fails the read-back.
#[tokio::test]
async fn a_removal_that_leaves_the_address_fails_the_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = with(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
            &[listed(MANAGED, 1), listed(MANAGED, 2)],
        )
        .await?;
        let name = interface(MANAGED)?;
        let operation = plan_acl_remove(fixture.context(), &name, &address(1)?).await?;
        let mut changes = fixture.changes().await?;

        let outcome = changes
            .apply_cli(acl_change_request(&name, &operation))
            .await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
