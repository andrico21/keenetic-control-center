//! A router with thousands of shares, directories and users never stalls the page of the
//! applications.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_domain::applications;
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
};
use serde_json::{Value, json};

use crate::support::{Fixture, PROFILES, TestResult};

/// A KN-3810 (which has every application) on `firmware` whose `show rc` answers carry `nodes`.
async fn router_with(firmware: Firmware, nodes: &[(&str, Value)]) -> TestResult<Fixture> {
    let faults = nodes
        .iter()
        .fold(FaultInjection::default(), |faults, (pointer, value)| {
            faults.rc_override(*pointer, value.clone())
        });
    let builder = FakeRouter::builder(Profile::new(Model::Kn3810, firmware)?).faults(faults);
    Fixture::spawn_builder(builder, None).await
}

/// A router with thousands of shares, directories and users never stalls a read.
///
/// The read for display returns the most the page shows and says how many it left out, and a
/// planner still names a row beyond them.
#[tokio::test]
async fn thousands_of_rows_are_cut_for_display_and_all_of_them_are_planned() -> TestResult {
    let rows = 3_000_usize;
    let shares: serde_json::Map<String, Value> = (0..rows)
        .map(|index| {
            (
                format!("share-{index}"),
                json!({"mount": format!("volume-1:/s{index}")}),
            )
        })
        .collect();
    let places: Vec<Value> = (0..rows)
        .map(|index| json!(format!("volume-1:/d{index}")))
        .collect();
    let users: serde_json::Map<String, Value> = (0..rows)
        .map(|index| (format!("user-{index}"), json!({"tag": ["cifs"]})))
        .collect();
    for firmware in PROFILES {
        let fixture = router_with(
            firmware,
            &[
                ("/cifs", json!({"share": shares})),
                ("/dlna", json!({"directory": places})),
                ("/user", Value::Object(users.clone())),
            ],
        )
        .await?;

        let state = applications::read(fixture.context()).await?;
        let last = applications::plan_share_remove(fixture.context(), "share-2999").await?;
        let place =
            applications::plan_directory_remove(fixture.context(), "volume-1:/d2999").await?;

        assert_eq!(
            state.cifs.shares.len(),
            applications::state::MAX_ROWS,
            "{firmware:?}"
        );
        assert_eq!(state.dlna.directories.len(), applications::state::MAX_ROWS);
        assert_eq!(state.smb_users.len(), applications::state::MAX_ROWS);
        assert_eq!(state.omitted, 3 * (rows - applications::state::MAX_ROWS));
        assert_eq!(
            last.commands.len() + place.commands.len(),
            2,
            "a row beyond the cut is planned"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
