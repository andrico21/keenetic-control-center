//! The read-backs of an access-list change: the line it writes, the type and a bounded
//! sample of the other addresses of the same interface.

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    wifi::{
        acl::AclType,
        acl_plan::{acl_change_request, plan_acl_add, plan_acl_clear, plan_acl_type},
    },
};
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::{
    helpers::{MANAGED, OTHER, address, configure, holds, interface, text},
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

/// The type is set on its own interface and read back; a router that keeps the old type
/// fails the read-back.
#[tokio::test]
async fn the_type_is_read_back_from_its_own_interface() -> TestResult {
    for firmware in PROFILES {
        let fixture = with(
            firmware,
            FaultInjection::default(),
            &[format!("interface {OTHER} mac access-list type deny")],
        )
        .await?;
        let name = interface(MANAGED)?;
        let operation = plan_acl_type(fixture.context(), &name, AclType::Permit).await?;
        let mut changes = fixture.changes().await?;
        drop(
            changes
                .apply_cli(acl_change_request(&name, &operation))
                .await?,
        );
        assert!(holds(
            &fixture,
            &format!("interface {MANAGED} mac access-list type permit")
        )?);
        assert!(holds(
            &fixture,
            &format!("interface {OTHER} mac access-list type deny")
        )?);
        drop(changes);
        fixture.shutdown().await?;

        // The neighbour holds the type the change asks for; the router keeps the old one.
        let stuck = with(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
            &[format!("interface {OTHER} mac access-list type permit")],
        )
        .await?;
        let stuck_type = plan_acl_type(stuck.context(), &name, AclType::Permit).await?;
        let mut stuck_changes = stuck.changes().await?;
        let outcome = stuck_changes
            .apply_cli(acl_change_request(&name, &stuck_type))
            .await;
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        stuck.shutdown().await?;
    }
    Ok(())
}

/// Clearing removes every address and leaves the type; an empty list has nothing to clear.
#[tokio::test]
async fn clearing_removes_every_address_and_keeps_the_type() -> TestResult {
    for firmware in PROFILES {
        let fixture = with(
            firmware,
            FaultInjection::default(),
            &[
                format!("interface {MANAGED} mac access-list type permit"),
                listed(MANAGED, 1),
                listed(MANAGED, 2),
                listed(OTHER, 1),
            ],
        )
        .await?;
        let name = interface(MANAGED)?;
        let operation = plan_acl_clear(fixture.context(), &name).await?;
        let mut changes = fixture.changes().await?;

        drop(
            changes
                .apply_cli(acl_change_request(&name, &operation))
                .await?,
        );

        assert!(holds(
            &fixture,
            &format!("interface {MANAGED} mac access-list type permit")
        )?);
        assert!(holds(&fixture, &listed(OTHER, 1))?, "{firmware:?}");
        assert!(!holds(&fixture, &listed(MANAGED, 1))? && !holds(&fixture, &listed(MANAGED, 2))?);
        let empty = plan_acl_clear(fixture.context(), &name).await;
        assert!(
            matches!(empty, Err(DomainError::ItemAbsent)),
            "{firmware:?}: {empty:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A clear goes on past a refused line.
///
/// Of three addresses, when the router refuses the removal of one, the other two are gone, the
/// refused one stays and the change ends with the router's refusal.
#[tokio::test]
async fn a_refused_line_of_a_clear_leaves_that_address_and_removes_the_others() -> TestResult {
    for firmware in PROFILES {
        let fixture = with(
            firmware,
            FaultInjection::default().fail_parse_matching(format!("address {}", text(2)), 1),
            &[listed(OTHER, 1), listed(OTHER, 2), listed(OTHER, 3)],
        )
        .await?;
        let name = interface(OTHER)?;
        let operation = plan_acl_clear(fixture.context(), &name).await?;
        let mut changes = fixture.changes().await?;

        let outcome = changes
            .apply_cli(acl_change_request(&name, &operation))
            .await;

        assert!(
            matches!(outcome, Err(WorkflowError::Rci(_))),
            "{firmware:?}: {outcome:?}"
        );
        assert!(
            holds(&fixture, &listed(OTHER, 2))?,
            "{firmware:?}: it stays"
        );
        assert!(
            !holds(&fixture, &listed(OTHER, 1))? && !holds(&fixture, &listed(OTHER, 3))?,
            "{firmware:?}: the others are gone"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A router that drops the other addresses with the change does not verify it.
#[tokio::test]
async fn a_router_that_drops_the_rest_of_the_list_does_not_verify_an_add() -> TestResult {
    for firmware in PROFILES {
        let fixture = with(
            firmware,
            FaultInjection::default(),
            &[listed(OTHER, 1), listed(OTHER, 2)],
        )
        .await?;
        let name = interface(OTHER)?;
        let operation = plan_acl_add(fixture.context(), &name, &address(3)?).await?;
        configure(
            &fixture,
            &[
                format!("no {}", listed(OTHER, 1)),
                format!("no {}", listed(OTHER, 2)),
            ],
        );
        configure(&fixture, &[listed(OTHER, 3)]);

        let mut failures = 0_usize;
        for spec in &operation.verify {
            if spec.check(&fixture.context().client).await.is_err() {
                failures = failures.saturating_add(1);
            }
        }

        assert!(
            failures >= 2,
            "{firmware:?}: {failures} of {}",
            operation.verify.len()
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A router that changes the type of the list with an add does not verify it: the type is
/// read back with the address.
#[tokio::test]
async fn a_router_that_changes_the_type_with_an_add_does_not_verify_it() -> TestResult {
    for firmware in PROFILES {
        let fixture = with(
            firmware,
            FaultInjection::default(),
            &[
                format!("interface {OTHER} mac access-list type deny"),
                listed(OTHER, 1),
            ],
        )
        .await?;
        let name = interface(OTHER)?;
        let operation = plan_acl_add(fixture.context(), &name, &address(2)?).await?;
        configure(
            &fixture,
            &[
                format!("interface {OTHER} mac access-list type permit"),
                listed(OTHER, 2),
            ],
        );

        let mut failed = Vec::new();
        for spec in &operation.verify {
            if spec.check(&fixture.context().client).await.is_err() {
                failed.push(spec.field.clone());
            }
        }

        assert!(
            failed.iter().any(|field| field.ends_with(" type")),
            "{firmware:?}: {failed:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A long list is read back by a bounded sample: every sampled address is one more
/// configuration download, so a list of any length stays a few reads.
#[tokio::test]
async fn a_long_list_is_read_back_by_a_bounded_sample() -> TestResult {
    for firmware in PROFILES {
        let lines: Vec<String> = (1..=40_u8).map(|n| listed(OTHER, n)).collect();
        let fixture = with(firmware, FaultInjection::default(), &lines).await?;
        let name = interface(OTHER)?;

        let operation = plan_acl_add(fixture.context(), &name, &address(100)?).await?;

        let reads = operation.verify.len();
        assert!(
            (2..=9).contains(&reads),
            "{firmware:?}: {reads} read-backs for 40 addresses"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
