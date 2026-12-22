//! The read-back of a call filter change, and the numbers that never reach a log or a `Debug`.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

use core::slice;

use kcc_app::workflow::WorkflowError;
use kcc_domain::nvox::{
    self,
    call_filter::{EntryChange, FilterList},
};
use kcc_testkit::FaultInjection;

use crate::{
    blocking, number,
    nvox_support::run,
    parsed,
    support::{PROFILES, TestResult, TraceCapture},
};

/// A router that acknowledges every line and keeps the old state is never reported done: not for
/// an addition, a removal, the removal of the last entry or an edit.
#[tokio::test]
async fn a_router_that_applies_nothing_is_never_reported_done() -> TestResult {
    for firmware in PROFILES {
        for (numbers, change) in [
            (vec![number(1)], EntryChange::Add(parsed(&number(2))?)),
            (
                vec![number(1), number(2)],
                EntryChange::Remove(parsed(&number(2))?),
            ),
            (vec![number(1)], EntryChange::Remove(parsed(&number(1))?)),
            (
                vec![number(1)],
                EntryChange::Replace {
                    from: parsed(&number(1))?,
                    to: parsed(&number(2))?,
                },
            ),
        ] {
            let faults = FaultInjection::default().silent_noop_path("parse");
            let fixture = blocking(firmware, faults, &numbers).await?;
            let plan = nvox::plan_filter_entry(
                fixture.context(),
                "line-1",
                FilterList::Blacklist,
                &change,
            )
            .await?;
            let mut changes = fixture.changes().await?;

            let outcome = nvox::apply(&mut changes, &plan).await;

            assert!(
                matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                "{firmware:?}: {outcome:?}"
            );
            drop(changes);
            fixture.shutdown().await?;
        }
    }
    Ok(())
}

/// No number reaches a log or a `Debug`: not of the read, the entry, the change or the plan.
#[tokio::test]
async fn no_number_reaches_a_log_or_a_debug() -> TestResult {
    let trace = TraceCapture::install();
    let planted = number(7);
    let fixture = blocking(
        PROFILES[1],
        FaultInjection::default(),
        slice::from_ref(&planted),
    )
    .await?;
    let entry = parsed(&number(8))?;
    let change = EntryChange::Add(entry.clone());
    let plan = nvox::plan_filter_entry(fixture.context(), "line-1", FilterList::Blacklist, &change)
        .await?;
    run(&mut fixture.changes().await?, &plan).await?;
    let filters = nvox::read_call_filters(fixture.context()).await?;

    let shown = format!("{filters:?} {entry:?} {change:?}");
    for secret in [planted.as_str(), number(8).as_str()] {
        assert!(!shown.contains(secret), "a Debug prints a number");
        assert!(
            !trace
                .text()
                .map_err(|error| error.to_string())?
                .contains(secret),
            "a log carries a number"
        );
    }
    fixture.shutdown().await
}
