//! The guards of an application filter profile addition: a foreign profile is never removed, and
//! every field is checked before anything is sent.

use kcc_domain::{
    DomainError,
    ntce::{
        self,
        profile_add::{MAX_RULES, ProfileAddError, ProfileSpec},
    },
};
use kcc_testkit::FaultInjection;

use crate::{
    ntce_support::{held, listing, listing_applications, seed, sent, with_schedule},
    profile_lines, spec,
    support::{PROFILES, TestResult},
};

/// Lesson 13: a profile somebody else creates under the name while the build prepares is not
/// ours: the build is refused as a conflict before a line went out, nothing is removed and
/// nothing was sent.
#[tokio::test]
async fn a_profile_created_by_somebody_else_while_the_add_prepares_is_left_alone() -> TestResult {
    use core::time::Duration;

    use tokio::time::timeout;

    let firmware = PROFILES[1];
    let fixture = listing(
        firmware,
        FaultInjection::default().latency(Duration::from_millis(60)),
    )
    .await?;
    let handle = fixture.handle();
    let mut changes = fixture.changes().await?;
    let wanted = spec(false);
    let meddling = async {
        timeout(
            Duration::from_secs(20),
            handle.wait_for_requests("GET", "/ci/startup-config.txt", 1),
        )
        .await?;
        assert!(handle.configure("ntce filter profile profile-1 type permit"));
        TestResult::Ok(())
    };

    let (outcome, meddled) = tokio::join!(
        ntce::filter::apply_profile_add(&mut changes, fixture.context(), &wanted),
        meddling
    );
    drop(changes);
    meddled?;
    let received = sent(&fixture);
    let kept = profile_lines(&fixture)?;
    fixture.shutdown().await?;

    assert!(
        matches!(&outcome, Err(ProfileAddError::NotCreated { source: _ })),
        "{outcome:?}"
    );
    assert_eq!(received, Vec::<String>::new());
    assert_eq!(kept, ["ntce filter profile profile-1 type permit"]);
    Ok(())
}

/// A profile that another change left holding another kind, description or rule than the
/// addition set is not removed: the outcome says it was left alone.
#[tokio::test]
async fn a_profile_changed_after_it_was_built_is_left_alone() -> TestResult {
    use core::time::Duration;

    use tokio::time::timeout;

    for edit in [
        "ntce filter profile profile-1 type permit",
        "ntce filter profile profile-1 application app-3",
        "ntce filter profile profile-1 description other-text",
    ] {
        let faults = FaultInjection::default()
            .latency(Duration::from_millis(60))
            .fail_parse_matching(" enable", 1);
        let fixture = listing(PROFILES[1], faults).await?;
        let handle = fixture.handle();
        let mut changes = fixture.changes().await?;
        let wanted = spec(true);
        let meddling = async {
            timeout(
                Duration::from_secs(20),
                handle.wait_for_requests("GET", "/rci/show/last-change", 5),
            )
            .await?;
            assert!(handle.configure(edit));
            TestResult::Ok(())
        };

        let (outcome, meddled) = tokio::join!(
            ntce::filter::apply_profile_add(&mut changes, fixture.context(), &wanted),
            meddling
        );
        drop(changes);
        meddled?;
        let kept = profile_lines(&fixture)?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(ProfileAddError::NotOurs {
                    source: _,
                    may_be_enabled: _
                })
            ),
            "{edit}: {outcome:?}"
        );
        assert!(kept.iter().any(|line| line == edit), "{edit}: {kept:?}");
    }
    Ok(())
}

/// A profile that a client or a segment was assigned after it was built is not removed either:
/// it holds what the addition set, but somebody uses it, and the outcome says it was left alone.
#[tokio::test]
async fn a_profile_somebody_assigned_after_it_was_built_is_left_alone() -> TestResult {
    use core::time::Duration;

    use tokio::time::timeout;

    for assignment in [
        "ntce filter assign host 02:00:00:00:61:01 profile-1",
        "ntce filter assign interface Bridge0 profile-1",
    ] {
        let faults = FaultInjection::default()
            .latency(Duration::from_millis(60))
            .fail_parse_matching(" enable", 1);
        let fixture = listing(PROFILES[1], faults).await?;
        let handle = fixture.handle();
        let mut changes = fixture.changes().await?;
        let wanted = spec(true);
        let meddling = async {
            timeout(
                Duration::from_secs(20),
                handle.wait_for_requests("GET", "/rci/show/last-change", 5),
            )
            .await?;
            assert!(handle.configure(assignment));
            TestResult::Ok(())
        };

        let (outcome, meddled) = tokio::join!(
            ntce::filter::apply_profile_add(&mut changes, fixture.context(), &wanted),
            meddling
        );
        drop(changes);
        meddled?;
        let kept = held(&fixture, "ntce filter")?;
        fixture.shutdown().await?;

        assert!(
            matches!(
                &outcome,
                Err(ProfileAddError::NotOurs {
                    source: _,
                    may_be_enabled: _
                })
            ),
            "{assignment}: {outcome:?}"
        );
        assert!(
            kept.iter().any(|line| line == assignment)
                && kept.iter().any(|line| line.ends_with("type deny")),
            "{assignment}: {kept:?}"
        );
    }
    Ok(())
}

/// Every field is validated before anything is sent.
///
/// A name that exists (in any letter case), a name or rule that is not one plain word, a rule
/// the router's tables do not list, a repeated rule, too many rules, a long description and an
/// unlisted schedule are refused unsent; on a firmware without the line, so is switching on.
#[tokio::test]
async fn every_field_is_checked_before_anything_is_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(&fixture, &["ntce filter profile profile-9 type deny"]);
        assert!(with_schedule(&fixture, "night"));
        let router = fixture.context();
        let plan = async |change: &dyn Fn(&mut ProfileSpec)| {
            let mut candidate = spec(false);
            change(&mut candidate);
            ntce::filter::plan_profile_add(router, &candidate).await
        };

        let exists = plan(&|candidate| candidate.name = "Profile-9".to_owned()).await;
        let hostile = plan(&|candidate| candidate.name = "profile-1; reboot".to_owned()).await;
        let spaced = plan(&|candidate| candidate.name = "profile 1".to_owned()).await;
        let rule =
            plan(&|candidate| candidate.applications = vec!["app-1; reboot".to_owned()]).await;
        let unlisted = plan(&|candidate| candidate.groups = vec!["planned-4".to_owned()]).await;
        let twice =
            plan(&|candidate| candidate.applications = vec!["app-1".into(), "app-1".into()]).await;
        let many = plan(&|candidate| {
            candidate.applications = (0..=MAX_RULES)
                .map(|index| format!("app-{index}"))
                .collect();
        })
        .await;
        let long = plan(&|candidate| candidate.description = Some("x".repeat(300))).await;
        let schedule = plan(&|candidate| {
            candidate.schedule = "planned-5".parse().ok();
        })
        .await;
        let enable = plan(&|candidate| candidate.enabled = true).await;

        assert!(
            matches!(exists, Err(DomainError::ItemExists)),
            "{firmware:?}"
        );
        assert!(matches!(hostile, Err(DomainError::InvalidCliToken)));
        assert!(matches!(spaced, Err(DomainError::InvalidCliToken)));
        assert!(matches!(rule, Err(DomainError::InvalidCliToken)));
        for refused in [unlisted, twice, many, long, schedule] {
            assert!(
                matches!(refused, Err(DomainError::Validation { issues: _ })),
                "{firmware:?}"
            );
        }
        assert_eq!(
            enable.is_ok(),
            router
                .catalog
                .lookup("ntce filter profile enable")
                .is_some(),
            "{firmware:?}"
        );
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The rules of a profile are capped: of applications the router lists, the cap is taken and
/// one more is refused unsent.
#[tokio::test]
async fn a_profile_takes_at_most_the_capped_number_of_listed_rules() -> TestResult {
    for firmware in PROFILES {
        let listed = u32::try_from(MAX_RULES)? + 5;
        let fixture = listing_applications(firmware, FaultInjection::default(), listed).await?;
        let router = fixture.context();
        let named = |count: usize| {
            let mut candidate = spec(false);
            candidate.applications = (1..=count).map(|index| format!("app-{index}")).collect();
            candidate
        };

        let at_cap = ntce::filter::plan_profile_add(router, &named(MAX_RULES)).await;
        let over = ntce::filter::plan_profile_add(router, &named(MAX_RULES + 1)).await;

        assert!(at_cap.is_ok(), "{firmware:?}");
        assert!(
            matches!(over, Err(DomainError::Validation { issues: _ })),
            "{firmware:?}"
        );
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A profile name is at most 64 characters: that many are taken and one more is refused
/// unsent.
#[tokio::test]
async fn a_profile_name_is_at_most_sixty_four_characters() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        let named = |length: usize| {
            let mut candidate = spec(false);
            candidate.name = "n".repeat(length);
            candidate
        };

        let longest = ntce::filter::plan_profile_add(fixture.context(), &named(64)).await;
        let over = ntce::filter::plan_profile_add(fixture.context(), &named(65)).await;

        assert!(longest.is_ok(), "{firmware:?}");
        assert!(
            matches!(over, Err(DomainError::InvalidCliToken)),
            "{firmware:?}"
        );
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}
