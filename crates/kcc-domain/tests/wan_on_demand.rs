//! The on-demand connection type of an Internet connection: its read, and its plans to switch
//! it on and off and to set and reset the time the router tries to connect.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "wan_on_demand/helpers.rs"]
mod helpers;
mod support;

use std::process;

use kcc_app::workflow::WorkflowError;
use kcc_catalog::Risk;
use kcc_domain::{
    ChangeOp, DomainError,
    wan::{self, on_demand},
};
use kcc_rci::ObjectName;
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Firmware, Model, Profile},
};

use crate::{
    helpers::{lines_received, prepare, rows, switch, time, with_connections},
    support::{Fixture, PROFILES, TestResult},
};

/// The request's verified fields.
fn verified(name: &str, operation: &ChangeOp) -> TestResult<Vec<String>> {
    let object = ObjectName::try_from(name.to_owned())?;
    Ok(wan::change_request(&object, operation)?
        .verify
        .iter()
        .map(|check| check.field.clone())
        .collect())
}

/// A connection is switched on demand, read back as its row and switched back, the other
/// connection's setting left alone, and the last one on demand included.
#[tokio::test]
async fn on_demand_is_switched_on_and_off_on_the_exact_connection() -> TestResult {
    const NAMES: [&str; 2] = ["PPPoE0", "PPPoE1"];
    for firmware in PROFILES {
        let fixture = with_connections(firmware, FaultInjection::default(), &NAMES).await?;

        let start = on_demand::read(fixture.context()).await?;
        switch(&fixture, "PPPoE0", true).await??;
        switch(&fixture, "PPPoE1", true).await??;
        let both = on_demand::read(fixture.context()).await?;
        switch(&fixture, "PPPoE0", false).await??;
        let one = on_demand::read(fixture.context()).await?;
        switch(&fixture, "PPPoE1", false).await??;
        let none = on_demand::read(fixture.context()).await?;
        let before = lines_received(&fixture);
        let again = on_demand::plan_enabled(fixture.context(), "PPPoE1", false).await;
        let after = lines_received(&fixture);
        fixture.shutdown().await?;

        let state = |on: [bool; 2]| {
            vec![
                ("PPPoE0".to_owned(), on[0], None),
                ("PPPoE1".to_owned(), on[1], None),
            ]
        };
        assert_eq!(rows(&start, &NAMES), state([false, false]));
        assert_eq!(rows(&both, &NAMES), state([true, true]));
        assert_eq!(rows(&one, &NAMES), state([false, true]));
        assert_eq!(rows(&none, &NAMES), state([false, false]));
        assert!(matches!(again, Err(DomainError::ItemAbsent)), "{again:?}");
        assert_eq!(before, after);
    }
    Ok(())
}

/// Only an interface the router lists with that exact spelling and with a priority is a
/// connection; nothing is sent for any other name.
#[tokio::test]
async fn the_connection_must_be_listed_with_a_priority_in_its_exact_spelling() -> TestResult {
    for firmware in PROFILES {
        let fixture = with_connections(firmware, FaultInjection::default(), &["PPPoE0"]).await?;
        assert!(fixture.handle().configure(&format!(
            "interface PPPoE1 authentication password planted-password-{}",
            process::id()
        )));
        let before = lines_received(&fixture);

        for typed in ["pppoe0", "PPPOE0", "0", "PPPoE00", "PPPoE1", "PPPoE7"] {
            let on = on_demand::plan_enabled(fixture.context(), typed, true).await;
            let timed = on_demand::plan_timeout(fixture.context(), typed, Some(30)).await;
            assert!(
                matches!(on, Err(DomainError::ItemAbsent)),
                "{typed}: {on:?}"
            );
            assert!(timed.is_err(), "{typed}: {timed:?}");
        }
        let after = lines_received(&fixture);
        fixture.shutdown().await?;

        assert_eq!(before, after);
    }
    Ok(())
}

/// The time the router tries to connect is 10 to 3600 seconds, set and reset to the default;
/// a router without the command refuses it, and resetting what is at the default is refused.
#[tokio::test]
async fn the_timeout_is_set_within_its_range_and_reset() -> TestResult {
    for firmware in PROFILES {
        let fixture = with_connections(firmware, FaultInjection::default(), &["PPPoE0"]).await?;
        let before = lines_received(&fixture);
        for seconds in [-1, 0, 9, 3601, i64::MAX] {
            let refused = on_demand::plan_timeout(fixture.context(), "PPPoE0", Some(seconds)).await;
            assert!(
                matches!(refused, Err(DomainError::Validation { issues: _ })),
                "{seconds}: {refused:?}"
            );
        }
        assert_eq!(before, lines_received(&fixture));
        if firmware == Firmware::V4_3 {
            let unknown = on_demand::plan_timeout(fixture.context(), "PPPoE0", Some(30)).await;
            fixture.shutdown().await?;
            assert!(
                matches!(unknown, Err(DomainError::Validation { issues: _ })),
                "{unknown:?}"
            );
            continue;
        }
        let unset = on_demand::plan_timeout(fixture.context(), "PPPoE0", None).await;
        assert!(matches!(unset, Err(DomainError::ItemAbsent)), "{unset:?}");

        let mut seen = Vec::new();
        for seconds in [10, 3600] {
            time(&fixture, "PPPoE0", Some(seconds)).await??;
            seen.push(rows(
                &on_demand::read(fixture.context()).await?,
                &["PPPoE0"],
            ));
        }
        time(&fixture, "PPPoE0", None).await??;
        let reset = on_demand::read(fixture.context()).await?;
        fixture.shutdown().await?;

        assert_eq!(
            seen,
            [
                [("PPPoE0".to_owned(), false, Some(10))],
                [("PPPoE0".to_owned(), false, Some(3600))]
            ]
        );
        assert_eq!(
            rows(&reset, &["PPPoE0"]),
            [("PPPoE0".to_owned(), false, None)]
        );
    }
    Ok(())
}

/// A router that answers a line and applies nothing is never reported done, for any of the
/// four lines.
#[tokio::test]
async fn a_router_that_applies_nothing_is_never_reported_done() -> TestResult {
    let faults = FaultInjection::default().silent_noop_path("parse");
    let kept = ["standby enable", "standby timeout 30"];
    for (planted, switched, timed) in [
        (&[][..], Some(true), None),
        (&kept[..], Some(false), None),
        (&[][..], None, Some(Some(60))),
        (&kept[..], None, Some(Some(60))),
        (&kept[..], None, Some(None)),
    ] {
        let fixture = with_connections(Firmware::V5_1, faults.clone(), &["PPPoE0"]).await?;
        for line in planted {
            assert!(
                fixture
                    .handle()
                    .configure(&format!("interface PPPoE0 {line}"))
            );
        }
        let outcome = match switched {
            Some(on) => switch(&fixture, "PPPoE0", on).await?,
            None => time(&fixture, "PPPoE0", timed.flatten()).await?,
        };
        fixture.shutdown().await?;

        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{planted:?} {switched:?} {timed:?}: {outcome:?}"
        );
    }
    Ok(())
}

/// The read-back holds the connection's own priority and every other connection's settings
/// beside the line that changes.
#[tokio::test]
async fn the_read_back_holds_the_other_connections_settings() -> TestResult {
    let fixture = with_connections(
        Firmware::V5_1,
        FaultInjection::default(),
        &["PPPoE0", "PPPoE1"],
    )
    .await?;
    for line in ["standby enable", "standby timeout 30"] {
        assert!(
            fixture
                .handle()
                .configure(&format!("interface PPPoE1 {line}"))
        );
    }

    let operation = on_demand::plan_enabled(fixture.context(), "PPPoE0", true).await?;
    let fields = verified("PPPoE0", &operation)?;
    fixture.shutdown().await?;

    for field in [
        "/interface/PPPoE0/standby/enable",
        "/interface/PPPoE0/ip/global",
        "/interface/PPPoE1/standby/enable",
        "/interface/PPPoE1/standby/timeout/seconds",
    ] {
        assert!(
            fields.iter().any(|seen| seen == field),
            "{field}: {fields:?}"
        );
    }
    Ok(())
}

/// A change is a management change when no interface can be told apart from the one kcc
/// reaches the router through, and an ordinary write for a connection that is not it.
#[tokio::test]
async fn the_change_is_a_management_change_where_the_connection_may_carry_kcc() -> TestResult {
    let reached = with_connections(Firmware::V5_1, FaultInjection::default(), &["PPPoE0"]).await?;
    let ordinary = on_demand::plan_enabled(reached.context(), "PPPoE0", true).await?;
    reached.shutdown().await?;

    let unreached =
        Fixture::spawn_unreached_builder(FakeRouter::builder(Profile::latest(Model::Kn1811)))
            .await?;
    prepare(&unreached, &["PPPoE0"]);
    let on = on_demand::plan_enabled(unreached.context(), "PPPoE0", true).await?;
    let timed = on_demand::plan_timeout(unreached.context(), "PPPoE0", Some(30)).await?;
    unreached.shutdown().await?;

    assert_eq!(ordinary.risk, Risk::Write);
    assert_eq!(on.risk, Risk::Management);
    assert_eq!(timed.risk, Risk::Management);
    Ok(())
}
