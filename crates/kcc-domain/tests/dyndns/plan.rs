//! Plans for one profile the router lists: listed first in its exact spelling, read back
//! from its own lines, the neighbours kept, removal of one and of the sole profile.

use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    dyndns::{change_request, plan, read, setting::Field},
};
use kcc_testkit::FaultInjection;

use crate::{
    helpers::{domain, holds, lines_received, name},
    support::{Fixture, PROFILES, TestResult},
};

/// Two profiles, `alpha` and `beta`, on a fresh router.
fn two_profiles(fixture: &Fixture) {
    for line in [
        "dyndns profile alpha type noip",
        "dyndns profile alpha domain alpha.example.invalid",
        "dyndns profile beta type duckdns",
        "dyndns profile beta domain beta.example.invalid",
    ] {
        assert!(fixture.handle().configure(line), "{line}");
    }
}

/// A plan for a profile the router does not list, or lists under another letter case, is
/// refused as absent and nothing is sent.
#[tokio::test]
async fn a_profile_that_is_not_listed_in_its_exact_spelling_is_refused() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        two_profiles(&fixture);
        let router = fixture.context();
        for spelling in ["ghost", "Alpha", "ALPHA", "alph"] {
            let target = name(spelling)?;
            let refusals = [
                plan::plan_set(router, &target, &domain("x.example.invalid")?)
                    .await
                    .map(drop),
                plan::plan_clear(router, &target, Field::Domain)
                    .await
                    .map(drop),
                plan::plan_remove(router, &target).await.map(drop),
            ];
            for refused in refusals {
                assert!(
                    matches!(refused, Err(DomainError::ItemAbsent)),
                    "{firmware:?} {spelling}: {refused:?}"
                );
            }
        }
        assert_eq!(lines_received(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A domain change reaches the listed profile and no other, and is verified on its own line.
#[tokio::test]
async fn a_domain_change_is_applied_to_its_own_profile() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        two_profiles(&fixture);
        let operation = plan::plan_set(
            fixture.context(),
            &name("beta")?,
            &domain("new.example.invalid")?,
        )
        .await?;
        assert_eq!(operation.risk, Risk::Write);

        let mut changes = fixture.changes().await?;
        drop(changes.apply_cli(change_request(&operation)).await?);

        assert!(holds(
            &fixture,
            "dyndns profile beta domain new.example.invalid"
        )?);
        assert!(holds(
            &fixture,
            "dyndns profile alpha domain alpha.example.invalid"
        )?);
        assert!(!holds(
            &fixture,
            "dyndns profile beta domain beta.example.invalid"
        )?);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A router that acknowledges a change and keeps the old state fails the read-back, even
/// when another profile holds the value the change sets.
#[tokio::test]
async fn a_neighbour_holding_the_new_value_does_not_verify_a_change_that_was_not_applied()
-> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        two_profiles(&fixture);
        // The neighbour already holds the value `beta` is asked to take.
        let operation = plan::plan_set(
            fixture.context(),
            &name("beta")?,
            &domain("alpha.example.invalid")?,
        )
        .await?;

        let mut changes = fixture.changes().await?;
        let outcome = changes.apply_cli(change_request(&operation)).await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        assert!(holds(
            &fixture,
            "dyndns profile beta domain beta.example.invalid"
        )?);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Clearing an option is verified by the line being gone, and a router that keeps it fails.
#[tokio::test]
async fn clearing_an_option_is_read_back_as_absent() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        two_profiles(&fixture);
        let operation =
            plan::plan_clear(fixture.context(), &name("alpha")?, Field::Service).await?;
        let mut changes = fixture.changes().await?;
        drop(changes.apply_cli(change_request(&operation)).await?);
        assert!(!holds(&fixture, "dyndns profile alpha type")?);
        assert!(holds(&fixture, "dyndns profile beta type duckdns")?);
        fixture.shutdown().await?;

        let stuck = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        two_profiles(&stuck);
        let kept = plan::plan_clear(stuck.context(), &name("alpha")?, Field::Service).await?;
        let mut stuck_changes = stuck.changes().await?;
        let outcome = stuck_changes.apply_cli(change_request(&kept)).await;
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        stuck.shutdown().await?;
    }
    Ok(())
}

/// A removal takes its own profile and leaves the one beside it.
#[tokio::test]
async fn a_removal_takes_only_its_own_profile() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        two_profiles(&fixture);
        let operation = plan::plan_remove(fixture.context(), &name("alpha")?).await?;
        assert_eq!(operation.risk, Risk::Write);
        let mut changes = fixture.changes().await?;

        drop(changes.apply_cli(change_request(&operation)).await?);

        let left: Vec<_> = read::profiles(fixture.context())
            .await?
            .into_iter()
            .map(|profile| profile.name)
            .collect();
        assert_eq!(left, ["beta"], "{firmware:?}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The sole profile is removed and verified, whatever the router answers for the parent
/// node it leaves empty.
#[tokio::test]
async fn the_sole_profile_is_removed_and_verified() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("dyndns profile alpha domain alpha.example.invalid")
        );
        let operation = plan::plan_remove(fixture.context(), &name("alpha")?).await?;
        let mut changes = fixture.changes().await?;

        drop(changes.apply_cli(change_request(&operation)).await?);

        assert_eq!(read::profiles(fixture.context()).await?, Vec::new());
        assert!(!holds(&fixture, "dyndns")?);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A router that acknowledges a removal and keeps the profile fails the read-back.
#[tokio::test]
async fn a_removal_that_leaves_the_profile_fails_the_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        assert!(
            fixture
                .handle()
                .configure("dyndns profile alpha domain alpha.example.invalid")
        );
        let operation = plan::plan_remove(fixture.context(), &name("alpha")?).await?;
        let mut changes = fixture.changes().await?;

        let outcome = changes.apply_cli(change_request(&operation)).await;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Every plan that reads the profiles also reads back that the others stay: a router that
/// drops a neighbour with the change does not verify it.
#[tokio::test]
async fn a_router_that_drops_a_neighbour_with_the_change_does_not_verify_it() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        two_profiles(&fixture);
        let router = fixture.context();
        let plans = [
            plan::plan_set(router, &name("alpha")?, &domain("new.example.invalid")?).await?,
            plan::plan_remove(router, &name("alpha")?).await?,
        ];
        assert!(fixture.handle().configure("no dyndns profile beta"));
        assert!(fixture.handle().configure("no dyndns profile alpha"));

        for operation in &plans {
            let mut failures = 0_usize;
            for spec in &operation.verify {
                if spec.check(&router.client).await.is_err() {
                    failures = failures.saturating_add(1);
                }
            }
            assert!(failures > 0, "{firmware:?}: {:?}", operation.verify);
        }
        fixture.shutdown().await?;
    }
    Ok(())
}
