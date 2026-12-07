//! The compensation of a failed addition removes only a profile the addition made.
//!
//! Somebody else may create a profile of the same name, or change the one the addition is
//! building, while the addition prepares (the startup configuration is backed up first) or
//! between two of its lines. An addition whose own preparation is refused as a conflict sent
//! nothing, and a profile that is not the one the addition built is left alone.

use core::time::Duration;

use kcc_app::workflow::WorkflowError;
use kcc_domain::dyndns::{add::AddError, apply_create};
use kcc_testkit::{FaultInjection, model::Firmware};
use tokio::time::timeout;

use crate::{
    add::full,
    helpers::{holds, lines_received},
    support::{Fixture, PROFILES, TestResult},
};

/// How long a test waits for the request that lets somebody else act.
const WAIT: Duration = Duration::from_secs(20);

/// The latency of every router answer: somebody else's change lands while the request that
/// triggered it waits to be answered.
const LATENCY: Duration = Duration::from_millis(60);

/// The `nth` request to `path` after the ones the router has logged already.
#[derive(Clone, Copy)]
struct Moment {
    /// The path.
    path: &'static str,
    /// Which of the later requests, from 1.
    nth: usize,
}

/// The read of `show last-change`, which every conflict check and refresh makes.
const fn last_change(nth: usize) -> Moment {
    Moment {
        path: "/rci/show/last-change",
        nth,
    }
}

/// How many `GET` requests to `moment`'s path the router has logged.
fn logged(fixture: &Fixture, moment: Moment) -> usize {
    fixture
        .handle()
        .request_log()
        .iter()
        .filter(|record| record.method().as_str() == "GET" && record.path() == moment.path)
        .count()
}

/// Adds `alpha` while somebody else makes `lines` on the router at `moment`.
async fn add_while(
    fixture: &Fixture,
    moment: Moment,
    lines: &[&str],
) -> TestResult<Result<(), AddError>> {
    let mut changes = fixture.changes().await?;
    let handle = fixture.handle();
    let awaited = logged(fixture, moment).saturating_add(moment.nth);
    let spec = full()?;
    let meddling = async {
        timeout(WAIT, handle.wait_for_requests("GET", moment.path, awaited)).await?;
        for line in lines {
            assert!(handle.configure(line), "{line}");
        }
        TestResult::Ok(())
    };
    let (outcome, meddled) = tokio::join!(
        apply_create(&mut changes, fixture.context(), &spec),
        meddling
    );
    drop(changes);
    meddled?;
    Ok(outcome.map(drop))
}

/// A router that is slow to answer.
async fn slow_router(firmware: Firmware) -> TestResult<Fixture> {
    Fixture::spawn_with_faults(firmware, FaultInjection::default().latency(LATENCY)).await
}

/// A profile that somebody else creates under the name while the addition prepares is left
/// alone, and the addition sends nothing: its preparation is refused as a conflict.
#[tokio::test]
async fn a_profile_created_by_somebody_else_while_the_add_prepares_is_left_alone() -> TestResult {
    for firmware in PROFILES {
        for (when, moment) in [
            ("before the first conflict check", last_change(1)),
            (
                "while the startup configuration is backed up",
                Moment {
                    path: "/ci/startup-config.txt",
                    nth: 1,
                },
            ),
            ("before the second conflict check", last_change(2)),
        ] {
            let fixture = slow_router(firmware).await?;
            let foreign = ["dyndns profile alpha domain foreign.example.invalid"];

            let outcome = add_while(&fixture, moment, &foreign).await?;

            let context = format!("{firmware:?} {when}: {outcome:?}");
            assert!(
                matches!(
                    &outcome,
                    Err(AddError::NotCreated { source })
                        if matches!(**source, WorkflowError::Conflict { agent: _ })
                ),
                "{context}"
            );
            assert_eq!(lines_received(&fixture), Vec::<String>::new(), "{context}");
            assert!(
                holds(
                    &fixture,
                    "dyndns profile alpha domain foreign.example.invalid"
                )?,
                "{context}"
            );
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// A profile somebody else changed after the addition began to build it is left alone.
///
/// The next line is refused as a conflict, the router lists the name with a domain the
/// addition did not set, so the removal is not sent and the outcome says so.
#[tokio::test]
async fn a_profile_somebody_else_changed_while_it_was_built_is_left_alone() -> TestResult {
    for firmware in PROFILES {
        let fixture = slow_router(firmware).await?;
        let foreign = ["dyndns profile alpha domain foreign.example.invalid"];

        let outcome = add_while(&fixture, last_change(4), &foreign).await?;

        let context = format!("{firmware:?}: {outcome:?}");
        assert!(
            matches!(&outcome, Err(AddError::NotOurs { source: _ })),
            "{context}"
        );
        let lines = lines_received(&fixture);
        assert_eq!(lines.len(), 1, "{context}: {lines:?}");
        assert!(
            holds(
                &fixture,
                "dyndns profile alpha domain foreign.example.invalid"
            )?,
            "{context}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Somebody else's change to something else between two lines makes the removal a refused
/// conflict.
///
/// The profile the addition made is left, and the outcome says it could not be removed;
/// nothing of the other change is touched.
#[tokio::test]
async fn a_removal_refused_as_a_conflict_leaves_the_profile_and_the_other_change() -> TestResult {
    for firmware in PROFILES {
        let fixture = slow_router(firmware).await?;
        let foreign = ["dyndns profile beta domain beta.example.invalid"];

        let outcome = add_while(&fixture, last_change(4), &foreign).await?;

        let context = format!("{firmware:?}: {outcome:?}");
        assert!(
            matches!(
                &outcome,
                Err(AddError::NotRemoved { source: _, removal, may_be_updating: false })
                    if matches!(**removal, WorkflowError::Conflict { agent: _ })
            ),
            "{context}"
        );
        assert!(holds(&fixture, "dyndns profile alpha url")?, "{context}");
        assert!(holds(&fixture, "dyndns profile beta domain")?, "{context}");
        assert!(
            lines_received(&fixture)
                .iter()
                .all(|line| !line.starts_with("no dyndns")),
            "{context}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
