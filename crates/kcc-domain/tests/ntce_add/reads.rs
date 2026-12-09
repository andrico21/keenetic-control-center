//! What a profile costs the router to plan: each reference table is listed once per plan, not
//! once per rule, however many rules the profile names.

use kcc_domain::ntce::{
    self,
    profile::{ProfileEdit, ProfileKind},
    profile_add::{MAX_RULES, ProfileSpec},
};
use kcc_testkit::FaultInjection;

use crate::{
    ntce_support::{listing_applications, seed, table_reads},
    support::{PROFILES, TestResult},
};

/// A profile naming `MAX_RULES` applications and both groups of the router's tables.
fn crowded() -> ProfileSpec {
    let mut spec = ProfileSpec::new("profile-1".to_owned(), ProfileKind::Deny);
    spec.applications = (1..=MAX_RULES).map(|id| format!("app-{id}")).collect();
    spec.groups = vec!["group-1".to_owned(), "group-2".to_owned()];
    spec
}

/// R23 F2: the plan of a profile with the most rules lists the application table once and the
/// group table once, and so does the addition, which plans again under the lease.
///
/// A plan that checked each rule against a fresh download would cost one full table per rule,
/// of a table of thousands of rows, twice; a profile with no rules lists no table at all.
#[tokio::test]
async fn a_profile_with_many_rules_lists_each_table_once_per_plan() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing_applications(firmware, FaultInjection::default(), 150).await?;
        let router = fixture.context();

        let bare = ntce::filter::plan_profile_add(
            router,
            &ProfileSpec::new("profile-0".to_owned(), ProfileKind::Deny),
        )
        .await?;
        let none = (
            table_reads(&fixture, "applications"),
            table_reads(&fixture, "groups"),
        );
        let planned = ntce::filter::plan_profile_add(router, &crowded()).await?;
        let planning = (
            table_reads(&fixture, "applications"),
            table_reads(&fixture, "groups"),
        );
        let mut changes = fixture.changes().await?;
        drop(ntce::filter::apply_profile_add(&mut changes, router, &crowded()).await?);
        let applying = (
            table_reads(&fixture, "applications"),
            table_reads(&fixture, "groups"),
        );

        assert_eq!(bare.commands.len(), 2, "{firmware:?}");
        assert_eq!(none, (0, 0), "{firmware:?}: no rule, no table");
        assert_eq!(planned.commands.len(), MAX_RULES + 4, "{firmware:?}");
        assert_eq!(planning, (1, 1), "{firmware:?}: one plan");
        assert_eq!(
            applying,
            (2, 2),
            "{firmware:?}: the addition plans once more"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A rule added to a profile that exists lists its table once, whichever table it names.
#[tokio::test]
async fn a_rule_added_to_a_profile_lists_its_table_once() -> TestResult {
    for firmware in PROFILES {
        let fixture = listing_applications(firmware, FaultInjection::default(), 150).await?;
        seed(&fixture, &["ntce filter profile profile-1 type deny"]);
        let router = fixture.context();

        drop(
            ntce::filter::plan_profile_edit(
                router,
                "profile-1",
                &ProfileEdit::AddApplication("app-9".into()),
            )
            .await?,
        );
        let after_application = (
            table_reads(&fixture, "applications"),
            table_reads(&fixture, "groups"),
        );
        drop(
            ntce::filter::plan_profile_edit(
                router,
                "profile-1",
                &ProfileEdit::AddGroup("group-1".into()),
            )
            .await?,
        );
        let after_group = (
            table_reads(&fixture, "applications"),
            table_reads(&fixture, "groups"),
        );

        assert_eq!(after_application, (1, 0), "{firmware:?}");
        assert_eq!(after_group, (1, 1), "{firmware:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}
