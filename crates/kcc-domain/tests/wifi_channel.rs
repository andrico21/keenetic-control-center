//! A radio's channel number: planned, sent, read back, and refused when it is no number.
//!
//! The 5.1 catalog types the `channel` argument as the keywords `auto` and `number`; a
//! channel number such as 6 was refused before anything was sent, so only `auto` could be set.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{DomainError, wifi};
use kcc_rci::ObjectName;
use kcc_testkit::FaultInjection;

use crate::support::{Fixture, PROFILES, TestResult};

/// The radio of the tests.
fn radio() -> TestResult<ObjectName> {
    Ok(ObjectName::try_from("WifiMaster0".to_owned())?)
}

/// Todo 34: a channel number is planned, applied and read back, as `auto` is.
///
/// The read-back is the radio's `channel` line in the running configuration.
#[tokio::test]
async fn a_channel_number_is_applied_and_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let name = radio()?;
        for channel in ["6", "36", "auto"] {
            let operation = wifi::plan_channel(fixture.context(), &name, channel)?;
            let mut changes = fixture.changes().await?;

            drop(
                changes
                    .apply_cli(wifi::change_request(&name, &operation)?)
                    .await?,
            );

            drop(changes);
            let running = fixture.handle().running_config_text();
            assert!(
                running.contains(&format!("channel {channel}")),
                "{firmware:?} {channel}: {running}"
            );
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 34: a router that ignores the write fails the read-back, and reports no success.
#[tokio::test]
async fn a_channel_the_router_did_not_take_fails_the_read_back() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        let name = radio()?;
        let operation = wifi::plan_channel(fixture.context(), &name, "6")?;
        let mut changes = fixture.changes().await?;

        let outcome = changes
            .apply_cli(wifi::change_request(&name, &operation)?)
            .await
            .map(drop);

        drop(changes);
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware:?}: {outcome:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Todo 34: what the catalog type refuses is still refused, before anything is sent.
///
/// Zero, a negative or fractional number, text and the manual's placeholder word `number`
/// are no channel. Which numbers a band takes is the router's business: a high one is sent.
#[tokio::test]
async fn what_is_no_channel_is_refused_unsent() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let name = radio()?;
        let before = fixture.handle().request_count();
        for channel in ["0", "-1", "6.5", "abc", "number", ""] {
            let planned = wifi::plan_channel(fixture.context(), &name, channel);

            assert!(
                matches!(planned, Err(DomainError::Validation { issues: _ })),
                "{firmware:?} {channel:?}: {planned:?}"
            );
        }
        let high = wifi::plan_channel(fixture.context(), &name, "400");
        assert!(high.is_ok(), "{firmware:?}: {high:?}");
        assert_eq!(fixture.handle().request_count(), before, "nothing sent");
        fixture.shutdown().await?;
    }
    Ok(())
}
