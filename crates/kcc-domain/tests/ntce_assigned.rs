//! A profile a client or a segment is assigned is edited under the rules of its assignment: it
//! never becomes a whitelist that names nothing, and the filter of a management segment is not
//! changed without the confirmation and the recovery timer.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "ntce_support/helpers.rs"]
mod ntce_support;
mod support;

use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    ntce::{
        self,
        profile::{ProfileEdit, ProfileKind},
    },
};
use kcc_testkit::FaultInjection;

use crate::{
    ntce_support::{behind_vlans, listing, seed, sent},
    support::{PROFILES, TestResult},
};

/// What each of the three profiles of the first test is assigned to: clients, or segments.
const ASSIGNEES: [(&str, [&str; 3]); 2] = [
    (
        "host",
        [
            "02:00:00:00:58:01",
            "02:00:00:00:58:02",
            "02:00:00:00:58:03",
        ],
    ),
    ("interface", ["Bridge0", "Bridge1", "ISP"]),
];

/// Lesson of R23 F1: the state `assign::assignable` refuses is not reached by an edit either.
///
/// An assigned blacklist with no rules is not made a whitelist, and the last rule of an
/// assigned whitelist is not removed, whether the profile is assigned to clients or to segments;
/// removing a rule that is not the last stays possible.
#[tokio::test]
async fn an_assigned_profile_is_not_edited_into_a_whitelist_that_names_nothing() -> TestResult {
    for firmware in PROFILES {
        for (kind, [first, second, third]) in ASSIGNEES {
            let assignment = format!("{kind} assignment");
            let fixture = listing(firmware, FaultInjection::default()).await?;
            seed(
                &fixture,
                &[
                    "ntce filter profile profile-1 type deny",
                    "ntce filter profile profile-2 type permit",
                    "ntce filter profile profile-2 application app-1",
                    "ntce filter profile profile-2 group group-1",
                    "ntce filter profile profile-3 type permit",
                    "ntce filter profile profile-3 application app-1",
                    &format!("ntce filter assign {kind} {first} profile-1"),
                    &format!("ntce filter assign {kind} {second} profile-2"),
                    &format!("ntce filter assign {kind} {third} profile-3"),
                ],
            );
            let router = fixture.context();

            let permit = ntce::filter::plan_profile_edit(
                router,
                "profile-1",
                &ProfileEdit::Kind(ProfileKind::Permit),
            )
            .await;
            let last = ntce::filter::plan_profile_edit(
                router,
                "profile-3",
                &ProfileEdit::RemoveApplication("app-1".into()),
            )
            .await;
            let one_of_two = ntce::filter::plan_profile_edit(
                router,
                "profile-2",
                &ProfileEdit::RemoveGroup("group-1".into()),
            )
            .await;

            assert!(
                matches!(permit, Err(DomainError::Validation { issues: _ })),
                "{firmware:?} {assignment}: an assigned blacklist became a whitelist"
            );
            assert!(
                matches!(last, Err(DomainError::Validation { issues: _ })),
                "{firmware:?} {assignment}: the last rule of an assigned whitelist went"
            );
            assert!(one_of_two.is_ok(), "{firmware:?} {assignment}");
            assert_eq!(sent(&fixture), Vec::<String>::new());
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// A profile nobody is assigned is edited into an empty whitelist and back without a refusal:
/// only the assignment makes the state one to refuse, since it cannot be assigned like that.
#[tokio::test]
async fn a_profile_nobody_is_assigned_may_be_made_a_whitelist_that_names_nothing() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(
            &fixture,
            &[
                "ntce filter profile profile-1 type deny",
                "ntce filter profile profile-2 type permit",
                "ntce filter profile profile-2 group group-1",
            ],
        );
        let router = fixture.context();

        let permit = ntce::filter::plan_profile_edit(
            router,
            "profile-1",
            &ProfileEdit::Kind(ProfileKind::Permit),
        )
        .await;
        let emptied = ntce::filter::plan_profile_edit(
            router,
            "profile-2",
            &ProfileEdit::RemoveGroup("group-1".into()),
        )
        .await;

        assert!(permit.is_ok() && emptied.is_ok(), "{firmware:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lessons 3 and 5 of the filter: what a profile does reaches every client behind the segment
/// it is assigned to, so every edit of it takes the management risk of that segment.
///
/// On a number-keyed, VLAN-only topology the bridge that carries kcc's connection is a
/// management change, a profile assigned to a client alone or to a port that does not carry it
/// is an ordinary write, and a segment the router no longer lists fails closed.
#[tokio::test]
async fn an_edit_of_a_profile_assigned_to_a_segment_takes_the_risk_of_that_segment() -> TestResult {
    let edits = [
        ProfileEdit::Kind(ProfileKind::Permit),
        ProfileEdit::Description(Some("two words".to_owned())),
        ProfileEdit::Description(None),
        ProfileEdit::Schedule(None),
        ProfileEdit::RemoveApplication("app-1".to_owned()),
        ProfileEdit::RemoveGroup("group-1".to_owned()),
        ProfileEdit::Enable,
    ];
    for firmware in PROFILES {
        for (assignment, expected) in [
            (
                "ntce filter assign interface Bridge0 profile-1",
                Risk::Management,
            ),
            (
                "ntce filter assign interface Gone0 profile-1",
                Risk::Management,
            ),
            (
                "ntce filter assign interface GigabitEthernet0/5 profile-1",
                Risk::Write,
            ),
            (
                "ntce filter assign host 02:00:00:00:58:05 profile-1",
                Risk::Write,
            ),
        ] {
            let fixture = behind_vlans(firmware).await?;
            seed(
                &fixture,
                &[
                    "ntce filter profile profile-1 type deny",
                    "ntce filter profile profile-1 description text-1",
                    "ntce filter profile profile-1 schedule weekdays",
                    "ntce filter profile profile-1 application app-1",
                    "ntce filter profile profile-1 group group-1",
                    assignment,
                ],
            );
            let has_enable = fixture
                .context()
                .catalog
                .lookup("ntce filter profile enable")
                .is_some();

            for edit in &edits {
                if matches!(edit, ProfileEdit::Enable) && !has_enable {
                    continue;
                }
                let plan =
                    ntce::filter::plan_profile_edit(fixture.context(), "profile-1", edit).await?;
                assert_eq!(plan.risk, expected, "{firmware:?} {assignment} {edit:?}");
            }
            assert_eq!(sent(&fixture), Vec::<String>::new());
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// A profile assigned to a harmless port and to the management bridge is edited at the highest
/// risk of the two, whichever the router lists first.
#[tokio::test]
async fn an_edit_of_a_profile_assigned_to_two_segments_takes_the_highest_risk() -> TestResult {
    let edits = [
        ProfileEdit::Kind(ProfileKind::Permit),
        ProfileEdit::Description(None),
        ProfileEdit::RemoveApplication("app-1".to_owned()),
    ];
    for firmware in PROFILES {
        for [first, second] in [
            ["GigabitEthernet0/5", "Bridge0"],
            ["Bridge0", "GigabitEthernet0/5"],
        ] {
            let fixture = behind_vlans(firmware).await?;
            seed(
                &fixture,
                &[
                    "ntce filter profile profile-1 type deny",
                    "ntce filter profile profile-1 description text-1",
                    "ntce filter profile profile-1 application app-1",
                    &format!("ntce filter assign interface {first} profile-1"),
                    &format!("ntce filter assign interface {second} profile-1"),
                ],
            );

            for edit in &edits {
                let plan =
                    ntce::filter::plan_profile_edit(fixture.context(), "profile-1", edit).await?;
                assert_eq!(
                    plan.risk,
                    Risk::Management,
                    "{firmware:?} {first} then {second} {edit:?}"
                );
            }
            assert_eq!(sent(&fixture), Vec::<String>::new());
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// The router may print the kind of a profile in capitals: it is still a whitelist, so the last
/// rule of an assigned one is not removed.
#[tokio::test]
async fn the_kind_of_an_assigned_profile_is_read_without_regard_to_case() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(
            &fixture,
            &[
                "ntce filter profile profile-1 type PERMIT",
                "ntce filter profile profile-1 application app-1",
                "ntce filter assign host 02:00:00:00:58:01 profile-1",
            ],
        );

        let last = ntce::filter::plan_profile_edit(
            fixture.context(),
            "profile-1",
            &ProfileEdit::RemoveApplication("app-1".into()),
        )
        .await;

        assert!(
            matches!(last, Err(DomainError::Validation { issues: _ })),
            "{firmware:?}: the last rule of an assigned PERMIT whitelist went"
        );
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}
