//! Assigning profiles to clients and segments, and removing the assignments.

use kcc_app::workflow::{PresencePredicate, WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::{DomainError, ntce::keyword};
use kcc_testkit::FaultInjection;

use crate::{
    ntce_support::{held, seed, sent},
    router::{behind_vlans, seed_references, with_filter},
    support::{Fixture, TestResult},
};

/// The profiles of the assignment tests.
const PROFILES: [&str; 2] = [
    "ip hotspot filter profile profile-1 object-group words-1",
    "ip hotspot filter profile profile-2 object-group words-2",
];

/// A router holding the two profiles.
async fn router(faults: FaultInjection) -> TestResult<Fixture> {
    let fixture = with_filter(faults).await?;
    seed_references(&fixture);
    seed(&fixture, &PROFILES);
    Ok(fixture)
}

/// A client's assignment replaces the row of the same client under the spelling the router
/// has, and takes no other client's row with it.
#[tokio::test]
async fn a_client_row_is_replaced_under_its_own_spelling_and_a_neighbour_stays() -> TestResult {
    let fixture = router(FaultInjection::default()).await?;
    seed(
        &fixture,
        &[
            "ip hotspot filter assign host 02:00:00:00:52:AA profile-1",
            "ip hotspot filter assign host 02:00:00:00:52:bb profile-1",
        ],
    );
    let plan =
        keyword::plan_assign_host(fixture.context(), "02:00:00:00:52:aa".parse()?, "profile-2")
            .await?;
    let mut changes = fixture.changes().await?;
    drop(keyword::apply(&mut changes, &plan).await?);
    drop(changes);
    let rows = held(&fixture, "ip hotspot filter assign")?;
    let same =
        keyword::plan_assign_host(fixture.context(), "02:00:00:00:52:bb".parse()?, "profile-1")
            .await;
    let unlisted =
        keyword::plan_assign_host(fixture.context(), "02:00:00:00:52:cc".parse()?, "Profile-1")
            .await;
    let all_ones = ["ff"; 6].join(":");
    let broadcast =
        keyword::plan_assign_host(fixture.context(), all_ones.parse()?, "profile-1").await;
    fixture.shutdown().await?;

    assert!(
        rows.contains(&"ip hotspot filter assign host 02:00:00:00:52:AA profile-2".to_owned()),
        "{rows:?}"
    );
    assert!(rows.contains(&"ip hotspot filter assign host 02:00:00:00:52:bb profile-1".to_owned()));
    assert_eq!(rows.len(), 2);
    assert!(matches!(same, Err(DomainError::ItemExists)));
    assert!(matches!(unlisted, Err(DomainError::ItemAbsent)));
    assert!(matches!(
        broadcast,
        Err(DomainError::Validation { issues: _ })
    ));
    Ok(())
}

/// The plan reads back the old row of a replaced assignment gone and the other client's row
/// still configured.
#[tokio::test]
async fn the_plan_reads_back_the_old_row_gone_and_the_neighbour_still_there() -> TestResult {
    let fixture = router(FaultInjection::default()).await?;
    seed(
        &fixture,
        &[
            "ip hotspot filter assign host 02:00:00:00:52:aa profile-1",
            "ip hotspot filter assign host 02:00:00:00:52:bb profile-1",
        ],
    );
    let plan =
        keyword::plan_assign_host(fixture.context(), "02:00:00:00:52:aa".parse()?, "profile-2")
            .await?;
    fixture.shutdown().await?;
    let words = |predicate: PresencePredicate| -> Vec<String> {
        plan.verify
            .iter()
            .filter(|spec| spec.predicate == Some(predicate))
            .filter_map(|spec| spec.expected.as_array())
            .map(|words| {
                words
                    .iter()
                    .filter_map(|word| word.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect()
    };
    assert_eq!(
        words(PresencePredicate::ConfigCommandAbsent),
        ["ip hotspot filter assign host 02:00:00:00:52:aa profile-1"]
    );
    assert!(
        words(PresencePredicate::ConfigCommand)
            .contains(&"ip hotspot filter assign host 02:00:00:00:52:bb profile-1".to_owned())
    );
    Ok(())
}

/// A router that acknowledges an assignment and keeps nothing, or keeps the old profile, fails
/// the read-back.
#[tokio::test]
async fn an_assignment_the_router_does_not_keep_fails_its_read_back() -> TestResult {
    let fixture = router(FaultInjection::default().silent_noop_path("parse")).await?;
    seed(
        &fixture,
        &["ip hotspot filter assign host 02:00:00:00:52:bb profile-2"],
    );
    let mut changes = fixture.changes().await?;
    let fresh =
        keyword::plan_assign_host(fixture.context(), "02:00:00:00:52:aa".parse()?, "profile-2")
            .await?;
    let moved =
        keyword::plan_assign_host(fixture.context(), "02:00:00:00:52:bb".parse()?, "profile-1")
            .await?;
    for plan in [&fresh, &moved] {
        let outcome = keyword::apply(&mut changes, plan).await;
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{outcome:?}"
        );
    }
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// A removal names its row: the router's no-address form removes every client's. It takes only
/// that client, refuses a profile it does not have, and the sole assignment verifies.
#[tokio::test]
async fn a_removal_names_its_row_and_the_sole_assignment_verifies() -> TestResult {
    let fixture = router(FaultInjection::default()).await?;
    seed(
        &fixture,
        &[
            "ip hotspot filter assign host 02:00:00:00:52:aa profile-1",
            "ip hotspot filter assign host 02:00:00:00:52:bb profile-2",
        ],
    );
    let router = fixture.context();
    let wrong =
        keyword::plan_remove_assign_host(router, "02:00:00:00:52:aa".parse()?, Some("profile-2"))
            .await;
    let absent = keyword::plan_remove_assign_host(router, "02:00:00:00:52:cc".parse()?, None).await;
    let mut changes = fixture.changes().await?;
    for (mac, expected) in [
        ("02:00:00:00:52:aa", "profile-1"),
        ("02:00:00:00:52:bb", "profile-2"),
    ] {
        let plan = keyword::plan_remove_assign_host(router, mac.parse()?, Some(expected)).await?;
        let line = plan
            .commands
            .first()
            .and_then(|command| command.expose_for_send().ok());
        assert_eq!(
            line.as_deref().map(String::as_str),
            Some(format!("no ip hotspot filter assign host {mac}").as_str())
        );
        drop(keyword::apply(&mut changes, &plan).await?);
        if mac.ends_with("aa") {
            let left = held(&fixture, "ip hotspot filter assign")?;
            assert_eq!(
                left,
                ["ip hotspot filter assign host 02:00:00:00:52:bb profile-2"]
            );
        }
    }
    drop(changes);
    let none = held(&fixture, "ip hotspot filter assign")?;
    fixture.shutdown().await?;
    assert_eq!(none, Vec::<String>::new());
    assert!(matches!(wrong, Err(DomainError::ItemAbsent)));
    assert!(matches!(absent, Err(DomainError::ItemAbsent)));
    Ok(())
}

/// A segment assignment is a management change under the id the router lists.
///
/// The segment is typed as the row's key or id and sent under the id; a case variant is refused
/// unsent; removing an assignment takes the same risk, also when the router no longer lists the
/// name.
#[tokio::test]
async fn a_segment_assignment_is_a_management_change_under_the_listed_interface() -> TestResult {
    let fixture = behind_vlans().await?;
    seed_references(&fixture);
    seed(&fixture, &PROFILES);
    let router = fixture.context();

    let bridge = keyword::plan_assign_interface(router, &"Bridge0".parse()?, "profile-1").await?;
    let variant = keyword::plan_assign_interface(router, &"bridge0".parse()?, "profile-1").await;
    let by_key = keyword::plan_assign_interface(router, &"2".parse()?, "profile-1").await?;
    seed(
        &fixture,
        &[
            "ip hotspot filter assign interface Bridge0 profile-1",
            "ip hotspot filter assign interface Gone0 profile-2",
        ],
    );
    let removal = keyword::plan_remove_assign_interface(router, &"Bridge0".parse()?, None).await?;
    let gone = keyword::plan_remove_assign_interface(router, &"Gone0".parse()?, None).await?;
    let line = by_key
        .commands
        .first()
        .and_then(|command| command.expose_for_send().ok());
    let received = sent(&fixture);
    fixture.shutdown().await?;

    assert_eq!(bridge.risk, Risk::Management);
    assert!(matches!(variant, Err(DomainError::ItemAbsent)));
    assert_eq!(
        line.as_deref().map(String::as_str),
        Some("ip hotspot filter assign interface GigabitEthernet0/2 profile-1")
    );
    assert_eq!(removal.risk, Risk::Management);
    assert_eq!(gone.risk, Risk::Management);
    assert_eq!(received, Vec::<String>::new());
    Ok(())
}
