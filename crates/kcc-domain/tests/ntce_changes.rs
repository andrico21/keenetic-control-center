//! `IntelliQoS`, the analyser's switches and the upstream rate limits: each is one catalog line,
//! named exactly as the router lists it, read back as the row it wrote with the rows beside
//! it, and an upstream limit is a management change.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

#[path = "ntce_support/helpers.rs"]
mod ntce_support;
mod support;
#[path = "ntce_changes/upstream.rs"]
mod upstream;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    ntce::{self, qos::Flag},
};
use kcc_testkit::{
    FakeRouter, FaultInjection,
    model::{Model, Profile},
};
use serde_json::json;

use crate::{
    ntce_support::{held, sent},
    support::{Fixture, PROFILES, TestResult},
};

/// `IntelliQoS` is switched by one line and read back as that row; switching it off is the
/// `no` line, and the rows beside it stay.
#[tokio::test]
async fn intelliqos_is_switched_by_one_line_and_the_categories_stay() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("ntce qos category surfing priority 1")
        );
        let mut changes = fixture.changes().await?;

        let on = ntce::plan_qos(fixture.context(), true).await?;
        drop(ntce::apply(&mut changes, &on).await?);
        let after_on = held(&fixture, "ntce qos")?;
        let off = ntce::plan_qos(fixture.context(), false).await?;
        drop(ntce::apply(&mut changes, &off).await?);

        assert_eq!(
            after_on,
            ["ntce qos category surfing priority 1", "ntce qos enable"],
            "{firmware:?}"
        );
        assert_eq!(
            held(&fixture, "ntce qos")?,
            ["ntce qos category surfing priority 1"]
        );
        assert_eq!(
            sent(&fixture).last().map(String::as_str),
            Some("no ntce qos enable")
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 6: a router that acknowledges a line and keeps the old state fails the read-back of
/// a switch, of a priority and of a flag; none verifies by a prefix or by a neighbour.
#[tokio::test]
async fn a_change_the_router_acknowledges_and_does_not_keep_fails_its_read_back() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default().silent_noop_path("parse");
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        for line in [
            "ntce qos category surfing priority 1",
            "ntce qos category gaming priority 2",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let mut changes = fixture.changes().await?;
        let plans = [
            ntce::plan_qos(fixture.context(), true).await?,
            ntce::plan_qos_priority(fixture.context(), "surfing", 7).await?,
            ntce::plan_flag(fixture.context(), Flag::MemoryWatcher, true)?,
        ];

        for plan in &plans {
            let outcome = ntce::apply(&mut changes, plan).await;
            assert!(
                matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                "{firmware:?}: {outcome:?}"
            );
        }
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 3: a category is sent as the router lists it; another letter case is refused before
/// anything is sent, and a priority replaces the old row and takes no neighbour.
#[tokio::test]
async fn a_category_is_named_as_the_router_lists_it() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "ntce qos category surfing priority 1",
            "ntce qos category gaming priority 4",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }

        let variant = ntce::plan_qos_priority(fixture.context(), "Surfing", 2).await;
        let unlisted = ntce::plan_qos_priority(fixture.context(), "work", 2).await;
        let mut changes = fixture.changes().await?;
        let plan = ntce::plan_qos_priority(fixture.context(), "surfing", 2).await?;
        drop(ntce::apply(&mut changes, &plan).await?);

        assert!(
            matches!(variant, Err(DomainError::ItemAbsent)),
            "{firmware:?}"
        );
        assert!(matches!(unlisted, Err(DomainError::ItemAbsent)));
        assert_eq!(
            held(&fixture, "ntce qos")?,
            [
                "ntce qos category surfing priority 2",
                "ntce qos category gaming priority 4"
            ],
            "{firmware:?}"
        );
        assert_eq!(
            sent(&fixture),
            ["ntce qos category surfing priority 2"],
            "only the planned line reached the router"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A priority of zero, and a category the catalog has no keyword for, are refused before a
/// request.
#[tokio::test]
async fn a_priority_the_catalog_refuses_is_never_sent() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(
            fixture
                .handle()
                .configure("ntce qos category planned-1 priority 1")
        );
        assert!(
            fixture
                .handle()
                .configure("ntce qos category surfing priority 1")
        );

        let zero = ntce::plan_qos_priority(fixture.context(), "surfing", 0).await;
        let unknown = ntce::plan_qos_priority(fixture.context(), "planned-1", 3).await;

        assert!(
            matches!(zero, Err(DomainError::Validation { issues: _ })),
            "{firmware:?}"
        );
        assert!(matches!(
            unknown,
            Err(DomainError::Validation { issues: _ })
        ));
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Lesson 2: returning a priority to the default removes only its row.
///
/// It refuses a category the router lists no priority for, and verifies the removal of the sole
/// row when the router then reports `ntce` as not found.
#[tokio::test]
async fn a_priority_reset_takes_its_own_row_and_the_sole_row_verifies() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        for line in [
            "ntce qos category surfing priority 1",
            "ntce qos category gaming priority 4",
        ] {
            assert!(fixture.handle().configure(line), "{line}");
        }
        let mut changes = fixture.changes().await?;

        for category in ["surfing", "gaming"] {
            let reset = ntce::plan_qos_priority_reset(fixture.context(), category).await?;
            drop(ntce::apply(&mut changes, &reset).await?);
        }
        let none = ntce::plan_qos_priority_reset(fixture.context(), "gaming").await;
        let remaining = ntce::read_configuration(fixture.context()).await?;

        assert_eq!(
            sent(&fixture),
            [
                "no ntce qos category surfing priority",
                "no ntce qos category gaming priority"
            ],
            "{firmware:?}"
        );
        assert!(matches!(none, Err(DomainError::ItemAbsent)));
        assert!(
            remaining.qos.categories.is_empty(),
            "the node is gone, not an error"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A category the router lists with no priority has none to return to the default: the reset is
/// refused as absent and nothing is sent.
#[tokio::test]
async fn a_category_with_no_priority_is_not_reset() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default()
            .rc_override("/ntce/qos/category", json!([{"category": "surfing"}]));
        let builder = FakeRouter::builder(Profile::new(Model::Kn1811, firmware)?).faults(faults);
        let fixture = Fixture::spawn_builder(builder, None).await?;

        let reset = ntce::plan_qos_priority_reset(fixture.context(), "surfing").await;

        assert!(
            matches!(reset, Err(DomainError::ItemAbsent)),
            "{firmware:?}"
        );
        assert_eq!(sent(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The analyser's switches are one line each; the `no` form switches them off.
#[tokio::test]
async fn the_analyser_switches_are_one_line_each() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let mut changes = fixture.changes().await?;
        for (flag, on) in [
            (Flag::MemoryWatcher, true),
            (Flag::Debug, true),
            (Flag::MemoryWatcher, false),
        ] {
            let plan = ntce::plan_flag(fixture.context(), flag, on)?;
            drop(ntce::apply(&mut changes, &plan).await?);
        }

        assert_eq!(held(&fixture, "ntce ")?, ["ntce debug"], "{firmware:?}");
        assert_eq!(
            sent(&fixture),
            [
                "ntce memory-watcher",
                "ntce debug",
                "no ntce memory-watcher"
            ]
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}
