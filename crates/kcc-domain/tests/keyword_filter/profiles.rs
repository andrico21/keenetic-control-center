//! One change of a profile that exists, and its removal.

use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    ntce::{keyword, keyword::profile::ProfileEdit},
};
use kcc_testkit::FaultInjection;

use crate::{
    ntce_support::{held, seed, sent},
    router::{behind_vlans, seed_references, with_filter, without_filter},
    support::{Fixture, TestResult},
};

/// A router holding two profiles, the first fully set and switched on.
async fn two_profiles(faults: FaultInjection) -> TestResult<Fixture> {
    let fixture = with_filter(faults).await?;
    seed_references(&fixture);
    seed(
        &fixture,
        &[
            "ip hotspot filter profile profile-1 description \"two words\"",
            "ip hotspot filter profile profile-1 object-group words-1",
            "ip hotspot filter profile profile-1 schedule night",
            "ip hotspot filter profile profile-1 enable",
            "ip hotspot filter profile profile-2 object-group words-2",
        ],
    );
    Ok(fixture)
}

/// Plans `change` to `name`, applies it and returns the router's lines of the profile.
async fn changed(fixture: &Fixture, name: &str, change: &ProfileEdit) -> TestResult<Vec<String>> {
    let plan = keyword::plan_edit(fixture.context(), name, change).await?;
    let mut changes = fixture.changes().await?;
    drop(keyword::apply(&mut changes, &plan).await?);
    drop(changes);
    held(fixture, &format!("ip hotspot filter profile {name}"))
}

/// Each change sets or clears its own line, leaves the profile's other lines and the other
/// profile alone.
#[tokio::test]
async fn each_change_sets_its_own_line_and_leaves_the_rest() -> TestResult {
    let fixture = two_profiles(FaultInjection::default()).await?;
    let other = held(&fixture, "ip hotspot filter profile profile-2")?;

    let description = changed(
        &fixture,
        "profile-1",
        &ProfileEdit::Description(Some("new text".into())),
    )
    .await?;
    let group = changed(
        &fixture,
        "profile-1",
        &ProfileEdit::ObjectGroup(Some("words-2".into())),
    )
    .await?;
    let schedule = changed(&fixture, "profile-1", &ProfileEdit::Schedule(None)).await?;
    let off = changed(&fixture, "profile-1", &ProfileEdit::Enabled(false)).await?;
    let on = changed(&fixture, "profile-1", &ProfileEdit::Enabled(true)).await?;
    let after = held(&fixture, "ip hotspot filter profile profile-2")?;
    fixture.shutdown().await?;

    let has = |lines: &[String], text: &str| lines.iter().any(|line| line.ends_with(text));
    assert!(
        has(&description, "description \"new text\"") || has(&description, "description new text")
    );
    assert!(has(&group, "object-group words-2") && !has(&group, "object-group words-1"));
    assert!(!has(&schedule, "schedule night") && has(&schedule, "enable"));
    assert!(!has(&off, " enable") && has(&on, " enable"));
    assert_eq!(other, after);
    Ok(())
}

/// A group is accepted only as the router lists it; a schedule, a description and a name are
/// checked too, and nothing is sent for any refusal.
#[tokio::test]
async fn a_value_the_router_does_not_list_is_refused_unsent() -> TestResult {
    let fixture = two_profiles(FaultInjection::default()).await?;
    let router = fixture.context();
    let plan =
        async |name: &str, change: ProfileEdit| keyword::plan_edit(router, name, &change).await;

    let variant = plan(
        "profile-1",
        ProfileEdit::ObjectGroup(Some("Words-2".into())),
    )
    .await;
    let unlisted = plan(
        "profile-1",
        ProfileEdit::ObjectGroup(Some("words-9".into())),
    )
    .await;
    let hostile = plan(
        "profile-1",
        ProfileEdit::ObjectGroup(Some("words-2; reboot".into())),
    )
    .await;
    let schedule = plan("profile-1", ProfileEdit::Schedule("planned".parse().ok())).await;
    let long = plan("profile-1", ProfileEdit::Description(Some("x".repeat(300)))).await;
    let name = plan("Profile-1", ProfileEdit::Enabled(false)).await;
    let received = sent(&fixture);
    fixture.shutdown().await?;

    assert!(
        matches!(variant, Err(DomainError::Validation { issues: _ })),
        "{variant:?}"
    );
    assert!(matches!(
        unlisted,
        Err(DomainError::Validation { issues: _ })
    ));
    assert!(matches!(hostile, Err(DomainError::InvalidCliToken)));
    assert!(matches!(
        schedule,
        Err(DomainError::Validation { issues: _ })
    ));
    assert!(matches!(long, Err(DomainError::Validation { issues: _ })));
    assert!(matches!(name, Err(DomainError::ItemAbsent)));
    assert_eq!(received, Vec::<String>::new());
    Ok(())
}

/// What the profile already holds is refused as present, and clearing what it lacks as absent.
#[tokio::test]
async fn a_change_that_is_already_true_is_refused() -> TestResult {
    let fixture = two_profiles(FaultInjection::default()).await?;
    let router = fixture.context();
    let same = keyword::plan_edit(router, "profile-1", &ProfileEdit::Enabled(true)).await;
    let group = keyword::plan_edit(
        router,
        "profile-1",
        &ProfileEdit::ObjectGroup(Some("words-1".into())),
    )
    .await;
    let off = keyword::plan_edit(router, "profile-2", &ProfileEdit::Enabled(false)).await;
    let text = keyword::plan_edit(router, "profile-2", &ProfileEdit::Description(None)).await;
    fixture.shutdown().await?;
    assert!(matches!(same, Err(DomainError::ItemExists)));
    assert!(matches!(group, Err(DomainError::ItemExists)));
    assert!(matches!(off, Err(DomainError::ItemAbsent)));
    assert!(matches!(text, Err(DomainError::ItemAbsent)));
    Ok(())
}

/// A router that acknowledges a change and keeps the old state fails the read-back, for each
/// kind of change.
#[tokio::test]
async fn a_change_the_router_does_not_keep_fails_its_read_back() -> TestResult {
    let fixture = two_profiles(FaultInjection::default().silent_noop_path("parse")).await?;
    let mut changes = fixture.changes().await?;
    for change in [
        ProfileEdit::Description(Some("new text".into())),
        ProfileEdit::ObjectGroup(Some("words-2".into())),
        ProfileEdit::Schedule(None),
        ProfileEdit::Enabled(false),
    ] {
        let plan = keyword::plan_edit(fixture.context(), "profile-1", &change).await?;
        let outcome = keyword::apply(&mut changes, &plan).await;
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{change:?}: {outcome:?}"
        );
    }
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// The sole profile is removed and verifies although the router then holds no filter line; a
/// profile that is listed after the removal fails it; a neighbour stays.
#[tokio::test]
async fn the_sole_profile_is_removed_and_a_neighbour_stays() -> TestResult {
    let fixture = two_profiles(FaultInjection::default()).await?;
    let mut changes = fixture.changes().await?;
    let first = keyword::plan_remove(fixture.context(), "profile-1").await?;
    drop(keyword::apply(&mut changes, &first).await?);
    let neighbour = held(&fixture, "ip hotspot filter profile")?;
    let variant = keyword::plan_remove(fixture.context(), "Profile-2").await;
    let sole = keyword::plan_remove(fixture.context(), "profile-2").await?;
    drop(keyword::apply(&mut changes, &sole).await?);
    let none = held(&fixture, "ip hotspot filter")?;
    let again = keyword::plan_remove(fixture.context(), "profile-2").await;
    drop(changes);
    fixture.shutdown().await?;

    assert_eq!(
        neighbour,
        ["ip hotspot filter profile profile-2 object-group words-2"]
    );
    assert_eq!(none, Vec::<String>::new());
    assert!(matches!(again, Err(DomainError::ItemAbsent)));
    assert!(matches!(variant, Err(DomainError::ItemAbsent)));
    Ok(())
}

/// A removal the router acknowledges and does not make fails its read-back.
#[tokio::test]
async fn a_removal_the_router_does_not_make_fails_its_read_back() -> TestResult {
    let fixture = two_profiles(FaultInjection::default().silent_noop_path("parse")).await?;
    let plan = keyword::plan_remove(fixture.context(), "profile-1").await?;
    let mut changes = fixture.changes().await?;
    let outcome = keyword::apply(&mut changes, &plan).await;
    drop(changes);
    fixture.shutdown().await?;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    Ok(())
}

/// A profile somebody uses is not removed, and a change of a profile assigned to the segment
/// kcc's connection runs through is a management change.
#[tokio::test]
async fn an_assigned_profile_is_kept_and_its_change_takes_the_segments_risk() -> TestResult {
    let fixture = behind_vlans().await?;
    seed_references(&fixture);
    seed(
        &fixture,
        &[
            "ip hotspot filter profile profile-1 object-group words-1",
            "ip hotspot filter profile profile-2 object-group words-2",
            "ip hotspot filter assign interface Bridge0 profile-1",
            "ip hotspot filter assign host 02:00:00:00:61:01 profile-2",
        ],
    );
    let router = fixture.context();
    let removal = keyword::plan_remove(router, "profile-1").await;
    let host_use = keyword::plan_remove(router, "profile-2").await;
    let on_bridge = keyword::plan_edit(router, "profile-1", &ProfileEdit::Enabled(true)).await?;
    let on_client = keyword::plan_edit(router, "profile-2", &ProfileEdit::Enabled(true)).await?;
    fixture.shutdown().await?;
    assert!(matches!(removal, Err(DomainError::FilterProfileInUse)));
    assert!(matches!(host_use, Err(DomainError::FilterProfileInUse)));
    assert_eq!(on_bridge.risk, Risk::Management);
    assert_eq!(on_client.risk, Risk::Write);
    Ok(())
}

/// A router without the component refuses every plan before it sends anything.
#[tokio::test]
async fn a_router_without_the_component_refuses_every_plan() -> TestResult {
    let fixture = without_filter().await?;
    let router = fixture.context();
    let edit = keyword::plan_edit(router, "profile-1", &ProfileEdit::Enabled(true)).await;
    let remove = keyword::plan_remove(router, "profile-1").await;
    let add = keyword::plan_add(router, &keyword::add::ProfileSpec::new("profile-1".into())).await;
    let host = keyword::plan_assign_host(router, "02:00:00:00:61:01".parse()?, "profile-1").await;
    let segment = keyword::plan_assign_interface(router, &"Bridge0".parse()?, "profile-1").await;
    let unassign =
        keyword::plan_remove_assign_host(router, "02:00:00:00:61:01".parse()?, None).await;
    let received = sent(&fixture);
    fixture.shutdown().await?;
    for outcome in [edit, remove, add, host, segment, unassign] {
        assert!(
            matches!(outcome, Err(DomainError::ComponentMissing)),
            "{outcome:?}"
        );
    }
    assert_eq!(received, Vec::<String>::new());
    Ok(())
}
