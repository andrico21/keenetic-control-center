//! Application filter profiles that exist: one member at a time, the rules by their short name,
//! the removal and every word a caller types.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "ntce_profiles/lifecycle.rs"]
mod lifecycle;
#[path = "ntce_support/helpers.rs"]
mod ntce_support;
mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    ntce::{
        self,
        profile::{ProfileEdit, ProfileKind},
    },
};
use kcc_testkit::FaultInjection;

use crate::{
    ntce_support::{held, listing, seed, sent},
    support::{PROFILES, TestResult},
};

/// A profile with a kind, a description and one rule, beside a second profile.
pub(crate) const PROFILES_SEEDED: [&str; 5] = [
    "ntce filter profile profile-1 type deny",
    "ntce filter profile profile-1 description text-1",
    "ntce filter profile profile-1 application app-1",
    "ntce filter profile profile-2 type permit",
    "ntce filter profile profile-2 group group-1",
];

/// Changing the kind replaces the old row and takes no line of the other profile with it; the
/// description is written quoted and verified as the same words.
#[tokio::test]
async fn a_member_replaces_its_old_row_and_the_other_profile_stays() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(&fixture, &PROFILES_SEEDED);
        let mut changes = fixture.changes().await?;

        let kind = ntce::filter::plan_profile_edit(
            fixture.context(),
            "profile-1",
            &ProfileEdit::Kind(ProfileKind::Permit),
        )
        .await?;
        drop(ntce::apply(&mut changes, &kind).await?);
        let text = ntce::filter::plan_profile_edit(
            fixture.context(),
            "profile-1",
            &ProfileEdit::Description(Some("two words".to_owned())),
        )
        .await?;
        drop(ntce::apply(&mut changes, &text).await?);

        let lines = held(&fixture, "ntce filter profile profile-1")?;
        assert!(
            lines.contains(&"ntce filter profile profile-1 type permit".to_owned())
                && !lines.iter().any(|line| line.contains("type deny")),
            "{firmware:?}: {lines:?}"
        );
        assert!(
            lines.iter().any(|line| line.contains("two words")),
            "{lines:?}"
        );
        assert!(
            !lines.iter().any(|line| line.contains("text-1")),
            "{lines:?}"
        );
        assert_eq!(
            held(&fixture, "ntce filter profile profile-2")?,
            [
                "ntce filter profile profile-2 type permit",
                "ntce filter profile profile-2 group group-1"
            ]
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 6: a router that acknowledges a profile line and keeps the old row fails the
/// read-back; the old row never stands for the new one.
#[tokio::test]
async fn a_profile_change_the_router_does_not_keep_fails_its_read_back() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = listing(firmware, faults).await?;
        seed(&fixture, &PROFILES_SEEDED);
        let mut changes = fixture.changes().await?;
        let plan = ntce::filter::plan_profile_edit(
            fixture.context(),
            "profile-1",
            &ProfileEdit::Kind(ProfileKind::Permit),
        )
        .await?;

        let outcome = ntce::apply(&mut changes, &plan).await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A rule is an application or group of the router's tables, added once and removed only when
/// the profile has it; a rule the profile holds that the table no longer lists can be removed.
#[tokio::test]
async fn a_rule_is_added_once_removed_when_held_and_named_by_a_listed_short_name() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(&fixture, &PROFILES_SEEDED);
        seed(
            &fixture,
            &["ntce filter profile profile-1 application legacy-1"],
        );
        let router = fixture.context();
        let mut changes = fixture.changes().await?;

        let add = ntce::filter::plan_profile_edit(
            router,
            "profile-1",
            &ProfileEdit::AddApplication("app-2".into()),
        )
        .await?;
        drop(ntce::apply(&mut changes, &add).await?);
        let again = ntce::filter::plan_profile_edit(
            router,
            "profile-1",
            &ProfileEdit::AddApplication("app-2".into()),
        )
        .await;
        let unlisted = ntce::filter::plan_profile_edit(
            router,
            "profile-1",
            &ProfileEdit::AddApplication("planned-9".into()),
        )
        .await;
        let group = ntce::filter::plan_profile_edit(
            router,
            "profile-1",
            &ProfileEdit::AddGroup("group-2".into()),
        )
        .await?;
        drop(ntce::apply(&mut changes, &group).await?);
        let gone = ntce::filter::plan_profile_edit(
            router,
            "profile-1",
            &ProfileEdit::RemoveApplication("legacy-1".into()),
        )
        .await?;
        drop(ntce::apply(&mut changes, &gone).await?);
        let missing = ntce::filter::plan_profile_edit(
            router,
            "profile-1",
            &ProfileEdit::RemoveApplication("app-3".into()),
        )
        .await;

        assert!(
            matches!(again, Err(DomainError::ItemExists)),
            "{firmware:?}"
        );
        assert!(matches!(
            unlisted,
            Err(DomainError::Validation { issues: _ })
        ));
        assert!(matches!(missing, Err(DomainError::ItemAbsent)));
        assert_eq!(
            held(&fixture, "ntce filter profile profile-1 ")?
                .into_iter()
                .filter(|line| line.contains("application") || line.contains("group"))
                .collect::<Vec<_>>(),
            [
                "ntce filter profile profile-1 application app-1",
                "ntce filter profile profile-1 application app-2",
                "ntce filter profile profile-1 group group-2"
            ],
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 3: a profile is named exactly as the router lists it; another letter case is refused
/// before anything is sent. A name that is not one plain word never becomes a second command.
#[tokio::test]
async fn a_profile_is_named_exactly_and_a_hostile_word_is_never_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(&fixture, &PROFILES_SEEDED);
        let router = fixture.context();

        let variant =
            ntce::filter::plan_profile_edit(router, "Profile-1", &ProfileEdit::Enable).await;
        let hostile =
            ntce::filter::plan_profile_edit(router, "profile-1; reboot", &ProfileEdit::Enable)
                .await;
        let rule = ntce::filter::plan_profile_edit(
            router,
            "profile-1",
            &ProfileEdit::AddApplication("app-1; reboot".into()),
        )
        .await;
        let long = ntce::filter::plan_profile_edit(
            router,
            "profile-1",
            &ProfileEdit::Description(Some("x".repeat(300))),
        )
        .await;
        let control = ntce::filter::plan_profile_edit(
            router,
            "profile-1",
            &ProfileEdit::Description(Some("a\nreboot".into())),
        )
        .await;

        assert!(
            matches!(variant, Err(DomainError::ItemAbsent)),
            "{firmware:?}"
        );
        assert!(matches!(hostile, Err(DomainError::ItemAbsent)));
        assert!(
            matches!(rule, Err(DomainError::InvalidCliToken)),
            "{rule:?}"
        );
        assert!(matches!(long, Err(DomainError::Validation { issues: _ })));
        assert!(matches!(control, Err(DomainError::InvalidCliToken)));
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}
