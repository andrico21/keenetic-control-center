//! A radio option is read back from its own radio: a neighbour radio that holds the same
//! option line never makes a write to another radio look applied.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::workflow::WorkflowError;
use kcc_domain::wifi::{
    self, RadioSwitch,
    radio_options::{plan_radio_standard, plan_radio_switch},
};
use kcc_rci::ObjectName;
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::support::{Fixture, PROFILES, TestResult, refused_by_catalog};

/// The radio `name`.
fn radio(name: &str) -> TestResult<ObjectName> {
    Ok(ObjectName::try_from(name.to_owned())?)
}

/// A neighbour radio that holds the option lines does not verify a write to another radio.
///
/// The router acknowledges every parser line and keeps nothing, and its radio `WifiMaster1`
/// holds the option lines a write to `WifiMaster0` would add: each write fails its read-back,
/// because the lines the read-back finds are the neighbour's. A firmware line whose catalog
/// lacks one of the options refuses its plan, and the others are written.
#[tokio::test]
async fn a_neighbour_radio_holding_the_option_does_not_verify_a_write_to_another_radio()
-> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_faults(
            firmware,
            FaultInjection::default().silent_noop_path("parse"),
        )
        .await?;
        for line in [
            "interface WifiMaster1 tx-burst",
            "interface WifiMaster1 downlink-mumimo",
            "interface WifiMaster1 compatibility N",
        ] {
            assert!(fixture.handle().configure(line), "{firmware:?} {line}");
        }
        let target = radio("WifiMaster0")?;
        let outcomes = [
            plan_radio_switch(fixture.context(), &target, RadioSwitch::TxBurst, true).await,
            plan_radio_switch(
                fixture.context(),
                &target,
                RadioSwitch::DownlinkMuMimo,
                true,
            )
            .await,
            plan_radio_standard(fixture.context(), &target, "N").await,
        ];
        let mut changes = fixture.changes().await?;

        let mut written = 0_usize;
        for outcome in outcomes {
            let Ok(plan) = outcome else {
                assert!(refused_by_catalog(&outcome), "{firmware:?}: {outcome:?}");
                continue;
            };
            let applied = changes
                .apply_cli(wifi::change_request(&target, &plan)?)
                .await;
            assert!(
                matches!(applied, Err(WorkflowError::VerificationFailed { field: _ })),
                "{firmware:?}: {applied:?}"
            );
            written = written.saturating_add(1);
        }

        drop(changes);
        fixture.shutdown().await?;
        assert!(written >= 1, "{firmware:?}: no option was written");
        if firmware == Firmware::V5_1 {
            assert_eq!(written, 3);
        }
    }
    Ok(())
}
