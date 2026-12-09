//! Removing, switching on and scheduling an application filter profile.

use kcc_domain::{
    DomainError,
    ntce::{self, profile::ProfileEdit},
};
use kcc_testkit::FaultInjection;

use crate::{
    PROFILES_SEEDED,
    ntce_support::{held, listing, seed, sent, with_schedule},
    support::{PROFILES, TestResult},
};

/// Lesson 2: removing a profile takes its lines and no other profile's.
///
/// Removing the sole profile verifies although the router then answers `ntce` as not found; a
/// profile a client or a segment is assigned is refused and one the router lists no row of is
/// absent.
#[tokio::test]
async fn a_profile_is_removed_alone_and_the_sole_profile_verifies() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(&fixture, &PROFILES_SEEDED);
        seed(
            &fixture,
            &["ntce filter assign host 02:00:00:00:53:01 profile-2"],
        );
        let router = fixture.context();
        let mut changes = fixture.changes().await?;

        let in_use = ntce::filter::plan_profile_remove(router, "profile-2").await;
        let first = ntce::filter::plan_profile_remove(router, "profile-1").await?;
        drop(ntce::apply(&mut changes, &first).await?);
        let absent = ntce::filter::plan_profile_remove(router, "profile-1").await;

        assert!(
            matches!(in_use, Err(DomainError::FilterProfileInUse)),
            "{firmware:?}"
        );
        assert!(matches!(absent, Err(DomainError::ItemAbsent)));
        assert_eq!(sent(&fixture), ["no ntce filter profile profile-1"]);
        assert_eq!(
            held(&fixture, "ntce filter profile profile-1")?,
            Vec::<String>::new()
        );
        assert_eq!(held(&fixture, "ntce filter profile profile-2")?.len(), 2);
        drop(changes);
        seed(&fixture, &["no ntce filter assign host"]);
        let mut again = fixture.changes().await?;
        let last = ntce::filter::plan_profile_remove(router, "profile-2").await?;
        drop(ntce::apply(&mut again, &last).await?);
        assert_eq!(ntce::read_configuration(router).await?.profiles, Vec::new());
        drop(again);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A profile is switched on as one line where the catalog has it (5.1) and refused before a
/// request where it has none; one that is on is not switched on again.
#[tokio::test]
async fn switching_a_profile_on_needs_the_line_the_firmware_has() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(&fixture, &PROFILES_SEEDED);
        let router = fixture.context();

        let plan = ntce::filter::plan_profile_edit(router, "profile-1", &ProfileEdit::Enable).await;

        if router
            .catalog
            .lookup("ntce filter profile enable")
            .is_some()
        {
            let mut changes = fixture.changes().await?;
            drop(ntce::apply(&mut changes, &plan?).await?);
            let again =
                ntce::filter::plan_profile_edit(router, "profile-1", &ProfileEdit::Enable).await;
            assert!(
                matches!(again, Err(DomainError::ItemExists)),
                "{firmware:?}"
            );
            assert_eq!(sent(&fixture), ["ntce filter profile profile-1 enable"]);
            drop(changes);
        } else {
            assert!(
                matches!(plan, Err(DomainError::Validation { issues: _ })),
                "{firmware:?}"
            );
            assert_eq!(sent(&fixture), Vec::<String>::new());
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A schedule is a schedule the router lists; it replaces the old one and can be cleared.
#[tokio::test]
async fn a_schedule_is_one_the_router_lists() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(&fixture, &PROFILES_SEEDED);
        assert!(with_schedule(&fixture, "night"));
        let router = fixture.context();
        let mut changes = fixture.changes().await?;

        let set = ntce::filter::plan_profile_edit(
            router,
            "profile-1",
            &ProfileEdit::Schedule(Some("night".parse()?)),
        )
        .await?;
        drop(ntce::apply(&mut changes, &set).await?);
        let unlisted = ntce::filter::plan_profile_edit(
            router,
            "profile-1",
            &ProfileEdit::Schedule(Some("planned-3".parse()?)),
        )
        .await;
        let clear =
            ntce::filter::plan_profile_edit(router, "profile-1", &ProfileEdit::Schedule(None))
                .await?;
        drop(ntce::apply(&mut changes, &clear).await?);

        assert!(
            matches!(unlisted, Err(DomainError::Validation { issues: _ })),
            "{firmware:?}"
        );
        assert!(
            !held(&fixture, "ntce filter profile profile-1")?
                .iter()
                .any(|line| line.contains("schedule"))
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
