//! The row an assignment is: a removal names the row as the router spells it, and an assignment
//! the segment already has is refused instead of sent again.

use kcc_domain::{DomainError, ntce};
use kcc_testkit::FaultInjection;

use crate::{
    ntce_support::{behind_vlans, held, listing, seed, sent},
    support::{PROFILES, TestResult},
};

/// The profiles of the tests: two blacklists.
const PROFILE_LINES: [&str; 2] = [
    "ntce filter profile profile-1 type deny",
    "ntce filter profile profile-2 type deny",
];

/// The line of a removal carries the spelling of the row the router lists, not the one typed.
///
/// A router that keeps a row whose MAC differs in letter case from the line takes the removal
/// as done: the read-back of the absent line is case-sensitive, so only the sent line and the
/// held rows prove the right row went.
#[tokio::test]
async fn a_removal_names_the_row_under_the_spelling_the_router_lists() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing(firmware, FaultInjection::default()).await?;
        seed(&fixture, &PROFILE_LINES);
        seed(
            &fixture,
            &[
                "ntce filter assign host 02:00:00:00:60:AA profile-1",
                "ntce filter assign host 02:00:00:00:60:bb profile-1",
            ],
        );
        let router = fixture.context();
        let mut changes = fixture.changes().await?;

        let plan =
            ntce::filter::plan_remove_assign_host(router, "02:00:00:00:60:aa".parse()?, None)
                .await?;
        let planned = plan
            .commands
            .first()
            .and_then(|command| command.expose_for_send().ok())
            .map(|text| text.to_string());
        drop(ntce::apply(&mut changes, &plan).await?);

        assert_eq!(
            planned.as_deref(),
            Some("no ntce filter assign host 02:00:00:00:60:AA"),
            "{firmware:?}"
        );
        assert_eq!(
            sent(&fixture),
            ["no ntce filter assign host 02:00:00:00:60:AA"]
        );
        assert_eq!(
            held(&fixture, "ntce filter assign")?,
            ["ntce filter assign host 02:00:00:00:60:bb profile-1"]
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A segment that already has the profile is refused as existing and nothing is sent; another
/// profile replaces the row, whose old profile is gone afterwards.
#[tokio::test]
async fn a_segment_assigned_the_same_profile_again_is_refused() -> TestResult {
    for firmware in PROFILES {
        let fixture = behind_vlans(firmware).await?;
        seed(&fixture, &PROFILE_LINES);
        seed(
            &fixture,
            &["ntce filter assign interface Bridge0 profile-1"],
        );
        let router = fixture.context();
        let mut changes = fixture.changes().await?;

        let same =
            ntce::filter::plan_assign_interface(router, &"Bridge0".parse()?, "profile-1").await;
        assert!(
            matches!(same, Err(DomainError::ItemExists)),
            "{firmware:?}: the same assignment is not sent again"
        );
        assert_eq!(sent(&fixture), Vec::<String>::new());

        let other =
            ntce::filter::plan_assign_interface(router, &"Bridge0".parse()?, "profile-2").await?;
        drop(ntce::apply(&mut changes, &other).await?);
        assert_eq!(
            held(&fixture, "ntce filter assign")?,
            ["ntce filter assign interface Bridge0 profile-2"],
            "{firmware:?}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
