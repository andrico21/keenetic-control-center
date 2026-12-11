//! Clearing the call history: a destructive change that needs the destructive permission, sent as
//! one line, with no readable postcondition (the router keeps no count a read could confirm).

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "nvox_support/helpers.rs"]
#[expect(
    dead_code,
    reason = "each integration crate uses only the helpers it needs"
)]
mod nvox_support;
mod support;

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::{nvox, verification};

use crate::{
    nvox_support::{run, sent},
    support::{Fixture, PROFILES, TestResult},
};

/// The plan is destructive and needs the destructive permission, on every firmware that has the
/// command; it is sent as the one line, and the registry lists it as an action whose reason is
/// documented.
#[tokio::test]
async fn clearing_the_call_history_is_a_destructive_change() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;

        let plan = nvox::plan_history_clear(fixture.context())?;
        let mut changes = fixture.changes().await?;
        run(&mut changes, &plan).await?;

        assert_eq!(plan.risk, Risk::Destructive, "{firmware:?}");
        assert_eq!(plan.permission, Permission::Destructive, "{firmware:?}");
        assert_eq!(sent(&fixture), ["nvox call-history clear"], "{firmware:?}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The clear is an action without a readable postcondition, and says why.
#[test]
fn the_clear_is_a_documented_action() {
    assert!(verification::action_without_state("nvox call-history clear").is_some());
}
