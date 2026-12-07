//! The staged addition: one change per line, the service last, nothing half made.

use std::process;

use kcc_domain::{
    DomainError,
    dyndns::{
        add::AddError,
        apply_create,
        create::ProfileSpec,
        plan_create, read,
        values::{Interval, UpdateUrl},
    },
};
use kcc_testkit::FaultInjection;
use secrecy::SecretString;

use crate::{
    helpers::{account, holds, lines_received, running, spec},
    support::{Fixture, PROFILES, TestResult},
};

/// The profile `alpha` with every option, the password built at run time.
pub(crate) fn full() -> TestResult<ProfileSpec> {
    Ok(spec("alpha", "noip", "alpha.example.invalid")?
        .with_account(
            account("user-1")?,
            Some(SecretString::from(format!("planted-{}", process::id()))),
        )
        .with_url(UpdateUrl::parse("https://dyn.example.invalid/update").ok_or("not a url")?)
        .with_send_address()
        .with_update_interval(Interval::new(0, 0, 10, 0).ok_or("not an interval")?))
}

/// The options of [`full`], in the order a profile is built, each with a distinguishing
/// substring of its line.
pub(crate) const STEPS: [&str; 7] = [
    "url",
    "username",
    "password",
    "update-interval",
    "domain",
    "send-address",
    "type",
];

/// A profile is added as one change per line: every option first, the service last, no batch.
#[tokio::test]
async fn a_profile_is_added_one_line_at_a_time_with_the_service_last() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;

        drop(
            apply_create(&mut changes, fixture.context(), &full()?)
                .await
                .map_err(|error| format!("{error:?}"))?,
        );

        let per_request: Vec<usize> = fixture
            .handle()
            .request_log()
            .iter()
            .map(|record| record.commands().count())
            .filter(|count| *count > 0)
            .collect();
        assert_eq!(per_request, [1; 7], "{firmware:?}: one line per change");
        let lines = lines_received(&fixture);
        let order: Vec<usize> = STEPS
            .iter()
            .map(|word| {
                // A line that carries the password is not logged.
                let shown = if *word == "password" {
                    "<secret-bearing line>"
                } else {
                    word
                };
                lines
                    .iter()
                    .position(|line| line.contains(shown))
                    .unwrap_or(usize::MAX)
            })
            .collect();
        assert_eq!(order, [0, 1, 2, 3, 4, 5, 6], "{firmware:?}: {lines:?}");
        let profiles = read::profiles(fixture.context()).await?;
        let [made] = profiles.as_slice() else {
            return Err(format!("{profiles:?}").into());
        };
        assert_eq!(made.service.as_deref(), Some("noip"));
        assert_eq!(made.domain.as_deref(), Some("alpha.example.invalid"));
        assert_eq!(made.username.as_deref(), Some("user-1"));
        assert_eq!(
            made.url.as_deref(),
            Some("https://dyn.example.invalid/update")
        );
        assert_eq!(made.send_address, Some(true));
        assert_eq!(made.update_interval, Interval::new(0, 0, 10, 0));
        assert!(made.password_set);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Each refused line leaves the router as it was found: the first leaves nothing to undo, a
/// later one is followed by the removal of the profile, and no line after it is sent.
#[tokio::test]
async fn a_refused_line_leaves_no_profile_behind() -> TestResult {
    for firmware in PROFILES {
        for (index, word) in STEPS.iter().enumerate() {
            let fixture = Fixture::spawn_with_faults(
                firmware,
                FaultInjection::default().fail_parse_matching(*word, 1),
            )
            .await?;
            let mut changes = fixture.changes().await?;

            let outcome = apply_create(&mut changes, fixture.context(), &full()?).await;

            let lines = lines_received(&fixture);
            let context = format!("{firmware:?} refused {word}: {outcome:?} {lines:?}");
            if index == 0 {
                assert!(
                    matches!(outcome, Err(AddError::NotCreated { source: _ })),
                    "{context}"
                );
                assert_eq!(lines.len(), 1, "{context}");
            } else {
                assert!(
                    matches!(outcome, Err(AddError::Removed { source: _ })),
                    "{context}"
                );
                assert_eq!(lines.len(), index.saturating_add(2), "{context}");
                assert_eq!(
                    lines.last().map(String::as_str),
                    Some("no dyndns profile alpha"),
                    "{context}"
                );
            }
            assert!(
                !holds(&fixture, "dyndns")?,
                "{context}: {:?}",
                running(&fixture)?
            );
            assert!(
                read::profiles(fixture.context()).await?.is_empty(),
                "{context}"
            );
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// A router that acknowledges the first line and keeps nothing fails the read-back of that
/// line, and no profile is left behind.
#[tokio::test]
async fn a_line_the_router_acknowledges_without_applying_is_not_taken_for_applied() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        let mut changes = fixture.changes().await?;

        let outcome = apply_create(&mut changes, fixture.context(), &full()?).await;

        assert!(
            matches!(outcome, Err(AddError::NotCreated { source: _ })),
            "{firmware:?}: {outcome:?}"
        );
        assert_eq!(lines_received(&fixture).len(), 1);
        assert_eq!(read::profiles(fixture.context()).await?, Vec::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// What the router is asked is refused before a line is sent: a name the router lists in
/// any letter case, a service the catalog lacks, a password over the catalog's bound.
#[tokio::test]
async fn an_addition_that_cannot_be_planned_sends_nothing() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("dyndns profile ALPHA domain a.example.invalid")
        );
        let router = fixture.context();
        let plans = [
            plan_create(router, &full()?).await.map(drop),
            plan_create(router, &spec("beta", "dynu", "beta.example.invalid")?)
                .await
                .map(drop),
            plan_create(
                router,
                &spec("beta", "noip", "beta.example.invalid")?.with_account(
                    account("user-1")?,
                    Some(SecretString::from("x".repeat(300))),
                ),
            )
            .await
            .map(drop),
        ];
        for refused in plans {
            assert!(
                matches!(refused, Err(DomainError::Validation { issues: _ })),
                "{firmware:?}: {refused:?}"
            );
        }
        let mut changes = fixture.changes().await?;
        let applied = apply_create(&mut changes, router, &full()?).await;
        assert!(matches!(applied, Err(AddError::Domain(_))), "{applied:?}");
        assert_eq!(lines_received(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}
