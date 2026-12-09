//! Assigning application filter profiles to clients and segments: the row of a client by its
//! MAC address as the router spells it, the profile exactly as listed, and the removal of an
//! assignment that never takes another's.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "ntce_support/helpers.rs"]
mod ntce_support;
#[path = "ntce_assign/plan.rs"]
mod plan;
#[path = "ntce_assign/rows.rs"]
mod rows;
mod support;

use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::{DomainError, ntce};
use kcc_testkit::FaultInjection;

use crate::{
    ntce_support::{behind_vlans, held, listing, seed, sent},
    support::{PROFILES, TestResult},
};

/// The profiles the assignment tests use: a blacklist, a whitelist with a rule and one with none.
const PROFILE_LINES: [&str; 4] = [
    "ntce filter profile profile-1 type deny",
    "ntce filter profile profile-2 type permit",
    "ntce filter profile profile-2 application app-1",
    "ntce filter profile profile-3 type permit",
];

/// A client's assignment names the profile exactly, replaces the row of the same client under
/// the spelling the router has and takes no other client's row with it.
#[tokio::test]
async fn a_client_row_is_replaced_under_its_own_spelling_and_a_neighbour_stays() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(&fixture, &PROFILE_LINES);
        seed(
            &fixture,
            &[
                "ntce filter assign host 02:00:00:00:52:AA profile-1",
                "ntce filter assign host 02:00:00:00:52:bb profile-1",
            ],
        );
        let router = fixture.context();
        let mut changes = fixture.changes().await?;

        let plan =
            ntce::filter::plan_assign_host(router, "02:00:00:00:52:aa".parse()?, "profile-2")
                .await?;
        drop(ntce::apply(&mut changes, &plan).await?);
        let same =
            ntce::filter::plan_assign_host(router, "02:00:00:00:52:aa".parse()?, "profile-2").await;
        let variant =
            ntce::filter::plan_assign_host(router, "02:00:00:00:52:bb".parse()?, "Profile-2").await;
        let unlisted =
            ntce::filter::plan_assign_host(router, "02:00:00:00:52:bb".parse()?, "profile-9").await;

        assert_eq!(
            sent(&fixture),
            ["ntce filter assign host 02:00:00:00:52:AA profile-2"],
            "{firmware:?}"
        );
        assert_eq!(
            held(&fixture, "ntce filter assign")?,
            [
                "ntce filter assign host 02:00:00:00:52:AA profile-2",
                "ntce filter assign host 02:00:00:00:52:bb profile-1"
            ]
        );
        assert!(matches!(same, Err(DomainError::ItemExists)));
        assert!(matches!(variant, Err(DomainError::ItemAbsent)));
        assert!(matches!(unlisted, Err(DomainError::ItemAbsent)));
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 6: a router that acknowledges the assignment and keeps nothing, or keeps another
/// client's row, fails the read-back; a client that already has another profile does not
/// verify by the old row.
#[tokio::test]
async fn an_assignment_the_router_does_not_keep_fails_its_read_back() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = listing(firmware, faults).await?;
        seed(&fixture, &PROFILE_LINES);
        seed(
            &fixture,
            &["ntce filter assign host 02:00:00:00:52:bb profile-2"],
        );
        let router = fixture.context();
        let mut changes = fixture.changes().await?;

        let fresh =
            ntce::filter::plan_assign_host(router, "02:00:00:00:52:aa".parse()?, "profile-2")
                .await?;
        let moved =
            ntce::filter::plan_assign_host(router, "02:00:00:00:52:bb".parse()?, "profile-1")
                .await?;

        for plan in [&fresh, &moved] {
            let outcome = ntce::apply(&mut changes, plan).await;
            assert!(
                matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                "{firmware:?}: {outcome:?}"
            );
        }
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A removal names its row, since the router's no-address form removes every client's.
///
/// It takes only that client, refuses a profile it does not have, and the sole assignment
/// verifies although the router then answers `ntce` as not found.
#[tokio::test]
async fn a_removal_names_its_row_and_the_sole_assignment_verifies() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(
            &fixture,
            &[
                "ntce filter assign host 02:00:00:00:52:aa profile-1",
                "ntce filter assign host 02:00:00:00:52:bb profile-1",
            ],
        );
        let router = fixture.context();
        let mut changes = fixture.changes().await?;

        let wrong = ntce::filter::plan_remove_assign_host(
            router,
            "02:00:00:00:52:aa".parse()?,
            Some("profile-2"),
        )
        .await;
        let unlisted =
            ntce::filter::plan_remove_assign_host(router, "02:00:00:00:52:cc".parse()?, None).await;
        for mac in ["02:00:00:00:52:aa", "02:00:00:00:52:bb"] {
            let plan =
                ntce::filter::plan_remove_assign_host(router, mac.parse()?, Some("profile-1"))
                    .await?;
            drop(ntce::apply(&mut changes, &plan).await?);
        }
        let node = ntce::read_configuration(router).await?;

        assert!(
            matches!(wrong, Err(DomainError::ItemAbsent)),
            "{firmware:?}"
        );
        assert!(matches!(unlisted, Err(DomainError::ItemAbsent)));
        assert_eq!(
            sent(&fixture),
            [
                "no ntce filter assign host 02:00:00:00:52:aa",
                "no ntce filter assign host 02:00:00:00:52:bb"
            ]
        );
        assert!(
            node.assignments.hosts.is_empty(),
            "the node vanished with its last row"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A whitelist that names nothing would block everything of its assignee and is not assigned;
/// a blacklist with no rules is.
#[tokio::test]
async fn a_whitelist_with_no_rules_is_not_assigned() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(&fixture, &PROFILE_LINES);
        let router = fixture.context();

        let empty =
            ntce::filter::plan_assign_host(router, "02:00:00:00:52:aa".parse()?, "profile-3").await;
        let named =
            ntce::filter::plan_assign_host(router, "02:00:00:00:52:aa".parse()?, "profile-2").await;
        let blacklist =
            ntce::filter::plan_assign_host(router, "02:00:00:00:52:aa".parse()?, "profile-1").await;
        let multicast_mac = format!("{:02x}:00:00:00:52:aa", 1_u8);
        let multicast =
            ntce::filter::plan_assign_host(router, multicast_mac.parse()?, "profile-1").await;

        assert!(
            matches!(empty, Err(DomainError::Validation { issues: _ })),
            "{firmware:?}"
        );
        assert!(named.is_ok() && blacklist.is_ok());
        assert!(matches!(
            multicast,
            Err(DomainError::Validation { issues: _ })
        ));
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lessons 3 and 5: a segment is typed as the row's key or id and sent under the id.
///
/// The bridge that carries kcc's connection is a management change; a case variant is refused
/// unsent; removing an assignment takes the same risk.
#[tokio::test]
async fn a_segment_assignment_is_a_management_change_under_the_listed_interface() -> TestResult {
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        seed(&fixture, &PROFILE_LINES);
        let router = fixture.context();

        let bridge =
            ntce::filter::plan_assign_interface(router, &"Bridge0".parse()?, "profile-1").await;
        let variant =
            ntce::filter::plan_assign_interface(router, &"bridge0".parse()?, "profile-1").await;
        let by_key =
            ntce::filter::plan_assign_interface(router, &"2".parse()?, "profile-1").await?;

        let risk = bridge?.risk;
        assert_eq!(risk, Risk::Management, "{firmware:?}");
        assert!(matches!(variant, Err(DomainError::ItemAbsent)));
        let line = by_key
            .commands
            .first()
            .and_then(|command| command.expose_for_send().ok())
            .map(|text| text.to_string());
        assert_eq!(
            line.as_deref(),
            Some("ntce filter assign interface GigabitEthernet0/2 profile-1")
        );
        seed(
            &fixture,
            &["ntce filter assign interface Bridge0 profile-1"],
        );
        let removal =
            ntce::filter::plan_remove_assign_interface(router, &"Bridge0".parse()?, None).await?;
        assert_eq!(removal.risk, Risk::Management);
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// An assignment left on a name the router no longer lists is taken away as a management
/// change: nothing proves the name is not the segment kcc's connection runs through.
#[tokio::test]
async fn an_assignment_left_on_an_unlisted_segment_is_removed_as_a_management_change() -> TestResult
{
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        seed(&fixture, &PROFILE_LINES);
        seed(&fixture, &["ntce filter assign interface Gone0 profile-1"]);

        let removal =
            ntce::filter::plan_remove_assign_interface(fixture.context(), &"Gone0".parse()?, None)
                .await?;

        assert_eq!(removal.risk, Risk::Management, "{firmware:?}");
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}
