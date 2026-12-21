//! The guards of a keyword filter profile addition: a foreign profile is never removed, and
//! every field is checked before anything is sent.

use core::time::Duration;

use kcc_domain::{
    DomainError,
    ntce::keyword::{
        self,
        add::{ProfileAddError, ProfileSpec},
    },
};
use kcc_testkit::FaultInjection;
use tokio::time::timeout;

use crate::{
    ntce_support::{held, seed, sent},
    profile_lines,
    router::{seed_references, with_filter},
    spec,
    support::TestResult,
};

/// A profile somebody else creates under the name while the build prepares is not ours: the
/// build is refused as a conflict before a line went out, nothing is removed and nothing was
/// sent.
#[tokio::test]
async fn a_profile_created_by_somebody_else_while_the_add_prepares_is_left_alone() -> TestResult {
    let fixture = with_filter(FaultInjection::default().latency(Duration::from_millis(60))).await?;
    seed_references(&fixture);
    let handle = fixture.handle();
    let mut changes = fixture.changes().await?;
    let wanted = spec(false);
    let meddling = async {
        timeout(
            Duration::from_secs(20),
            handle.wait_for_requests("GET", "/ci/startup-config.txt", 1),
        )
        .await?;
        assert!(handle.configure("ip hotspot filter profile profile-1 object-group words-2"));
        TestResult::Ok(())
    };
    let (outcome, meddled) = tokio::join!(
        keyword::apply_add(&mut changes, fixture.context(), &wanted),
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
    assert_eq!(
        kept,
        ["ip hotspot filter profile profile-1 object-group words-2"]
    );
    Ok(())
}

/// Runs the addition of `wanted` on a slow router while somebody else changes it.
///
/// The `failing` line is refused once, `edit` lands after the `reads`-th read of the router's
/// last change, and the outcome and the router's keyword filter lines are returned.
async fn meddled(
    wanted: &ProfileSpec,
    failing: &str,
    edit: &str,
    reads: usize,
) -> TestResult<(Result<(), ProfileAddError>, Vec<String>)> {
    let faults = FaultInjection::default()
        .latency(Duration::from_millis(60))
        .fail_parse_matching(failing, 1);
    let fixture = with_filter(faults).await?;
    seed_references(&fixture);
    seed(&fixture, &["schedule day"]);
    let handle = fixture.handle();
    let mut changes = fixture.changes().await?;
    let meddling = async {
        timeout(
            Duration::from_secs(20),
            handle.wait_for_requests("GET", "/rci/show/last-change", reads),
        )
        .await?;
        assert!(handle.configure(edit), "{edit}");
        TestResult::Ok(())
    };
    let (outcome, edited) = tokio::join!(
        keyword::apply_add(&mut changes, fixture.context(), wanted),
        meddling
    );
    drop(changes);
    edited?;
    let kept = held(&fixture, "ip hotspot filter")?;
    fixture.shutdown().await?;
    Ok((outcome.map(drop), kept))
}

/// A profile another change left holding another description, group or schedule than the
/// addition set, and one somebody assigned, are not removed: the outcome says it was left
/// alone.
#[tokio::test]
async fn a_profile_changed_after_it_was_built_is_left_alone() -> TestResult {
    for edit in [
        "ip hotspot filter profile profile-1 object-group words-2",
        "ip hotspot filter profile profile-1 description other-text",
        "ip hotspot filter profile profile-1 schedule day",
        "ip hotspot filter assign host 02:00:00:00:61:01 profile-1",
        "ip hotspot filter assign interface Bridge0 profile-1",
    ] {
        let (outcome, kept) = meddled(&spec(true), "profile-1 enable", edit, 5).await?;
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

/// A profile somebody switched on while the addition's build was failing is not ours: the
/// addition never sent its switching on, so the switch is not its own.
#[tokio::test]
async fn a_profile_somebody_switched_on_is_left_alone() -> TestResult {
    let edit = "ip hotspot filter profile profile-1 enable";
    let (outcome, kept) = meddled(&spec(false), "description", edit, 4).await?;
    assert!(
        matches!(
            &outcome,
            Err(ProfileAddError::NotOurs {
                source: _,
                may_be_enabled: false
            })
        ),
        "{outcome:?}"
    );
    assert!(kept.iter().any(|line| line == edit), "{kept:?}");
    Ok(())
}

/// Every field is validated before anything is sent.
///
/// A name that exists (in any letter case), a name or group that is not one plain word, a group
/// the router does not list or lists under another spelling, a long description and an unlisted
/// schedule are refused.
#[tokio::test]
async fn every_field_is_checked_before_anything_is_sent() -> TestResult {
    let fixture = with_filter(FaultInjection::default()).await?;
    seed_references(&fixture);
    seed(&fixture, &["ip hotspot filter profile profile-9"]);
    let router = fixture.context();
    let plan = async |change: &dyn Fn(&mut ProfileSpec)| {
        let mut candidate = spec(false);
        change(&mut candidate);
        keyword::plan_add(router, &candidate).await
    };

    let exists = plan(&|candidate| candidate.name = "Profile-9".to_owned()).await;
    let hostile = plan(&|candidate| candidate.name = "profile-1; reboot".to_owned()).await;
    let spaced = plan(&|candidate| candidate.name = "profile 1".to_owned()).await;
    let group =
        plan(&|candidate| candidate.object_group = Some("words-1; reboot".to_owned())).await;
    let variant = plan(&|candidate| candidate.object_group = Some("Words-1".to_owned())).await;
    let unlisted = plan(&|candidate| candidate.object_group = Some("words-9".to_owned())).await;
    let long = plan(&|candidate| candidate.description = Some("x".repeat(300))).await;
    let schedule = plan(&|candidate| candidate.schedule = "planned".parse().ok()).await;
    let valid = plan(&|_candidate| {}).await;
    let received = sent(&fixture);
    fixture.shutdown().await?;

    assert!(matches!(exists, Err(DomainError::ItemExists)), "{exists:?}");
    for refused in [hostile, spaced, group] {
        assert!(
            matches!(refused, Err(DomainError::InvalidCliToken)),
            "{refused:?}"
        );
    }
    for refused in [variant, unlisted, long, schedule] {
        assert!(
            matches!(refused, Err(DomainError::Validation { issues: _ })),
            "{refused:?}"
        );
    }
    assert!(valid.is_ok(), "{valid:?}");
    assert_eq!(received, Vec::<String>::new());
    Ok(())
}

/// The addition's build reads back the other profiles' lines as still configured, so a router
/// that takes a neighbour with the change fails the read-back.
#[tokio::test]
async fn the_build_reads_back_the_neighbour_profiles_still_there() -> TestResult {
    use kcc_app::workflow::PresencePredicate;

    let fixture = with_filter(FaultInjection::default()).await?;
    seed_references(&fixture);
    seed(
        &fixture,
        &["ip hotspot filter profile profile-9 object-group words-2"],
    );
    let plan = keyword::plan_add(fixture.context(), &spec(false)).await?;
    fixture.shutdown().await?;
    let present: Vec<String> = plan
        .verify
        .iter()
        .filter(|spec| spec.predicate == Some(PresencePredicate::ConfigCommand))
        .filter_map(|spec| spec.expected.as_array())
        .map(|words| {
            words
                .iter()
                .filter_map(|word| word.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    assert!(
        present.contains(&"ip hotspot filter profile profile-9 object-group words-2".to_owned()),
        "{present:?}"
    );
    Ok(())
}

/// A profile somebody deletes between the build and the switching on is not re-created bare
/// and enabled: the switching on reads the build back, so it fails, and the addition leaves
/// no profile behind.
#[tokio::test]
async fn a_profile_deleted_between_the_build_and_the_switching_on_is_not_recreated() -> TestResult {
    let edit = "no ip hotspot filter profile profile-1";
    for reads in [4, 5] {
        let (outcome, kept) = meddled(&spec(true), "never-sent", edit, reads).await?;
        assert!(outcome.is_err(), "{reads}: {outcome:?}");
        assert_eq!(kept, Vec::<String>::new(), "{reads}");
    }
    Ok(())
}
