//! The conntrack limits planned, applied and returned to the default through the change
//! workflow, one at a time while the others stay.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::permissions::Permission;
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    system::{
        conntrack::{self, Kind, Limit, MIN_MAX_ENTRIES},
        setting,
    },
};
use kcc_testkit::model::Firmware;
use serde_json::json;

use crate::support::{Fixture, PROFILES, TestResult};

/// Each conntrack limit is set, read back and returned to the default by its `no` form while
/// the others stay; a limit that is not configured has nothing to remove.
#[tokio::test]
async fn conntrack_limits_are_set_and_returned_one_at_a_time() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let mut changes = fixture.changes().await?;
        assert!(matches!(
            conntrack::plan_reset(router, Kind::LockoutDuration).await,
            Err(DomainError::ItemAbsent)
        ));

        for (kind, value) in [
            (Kind::MaxEntries, Some(Limit::new(4_096)?)),
            (Kind::LockoutDisable, None),
            (Kind::LockoutDuration, Some(Limit::new(90)?)),
            (Kind::LockoutThreshold, Some(Limit::new(200)?)),
            (Kind::SweepThreshold, Some(Limit::new(2_048)?)),
        ] {
            drop(
                changes
                    .apply_cli(setting::request(
                        &conntrack::plan(router, kind, value).await?,
                    )?)
                    .await?,
            );
        }
        let limits = conntrack::read(router).await?.limits;
        assert_eq!(limits.max_entries, Some(4_096), "{firmware}");
        assert_eq!(limits.lockout.disable, Some(true), "{firmware}");
        assert_eq!(limits.lockout.duration, Some(90), "{firmware}");
        assert_eq!(limits.lockout.threshold.public, Some(200), "{firmware}");
        assert_eq!(limits.sweep.threshold, Some(2_048), "{firmware}");

        let reset = conntrack::plan_reset(router, Kind::LockoutDuration).await?;
        assert_eq!(
            reset.risk,
            Risk::Write,
            "a return to the default is class Write, not the catalog's Destructive for a `no` line ({firmware})"
        );
        assert_eq!(reset.permission, Permission::Write, "{firmware}");
        drop(changes.apply_cli(setting::request(&reset)?).await?);
        let after = conntrack::read(router).await?.limits;
        assert_eq!(after.lockout.duration, None, "{firmware}");
        assert_eq!(
            after.max_entries,
            Some(4_096),
            "the neighbour stays ({firmware})"
        );
        assert_eq!(after.sweep.threshold, Some(2_048), "{firmware}");
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The maximum number of tracked connections has no `no` form in the catalog, so its reset
/// is refused instead of being sent.
#[tokio::test]
async fn the_connection_limit_has_no_reset() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let router = fixture.context();
    let mut changes = fixture.changes().await?;
    drop(
        changes
            .apply_cli(setting::request(
                &conntrack::plan(router, Kind::MaxEntries, Some(Limit::new(4_096)?)).await?,
            )?)
            .await?,
    );

    let refused = conntrack::plan_reset(router, Kind::MaxEntries).await;

    assert!(matches!(
        refused,
        Err(DomainError::Validation { issues: _ })
    ));
    drop(changes);
    fixture.shutdown().await
}

/// A limit of zero, past the router's number range, or given to a switch (or missing from a
/// number) is a typed refusal.
#[tokio::test]
async fn a_conntrack_limit_outside_its_bound_is_refused_unsent() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let router = fixture.context();
    let before = fixture.handle().request_count();

    assert!(matches!(
        Limit::new(0),
        Err(DomainError::Validation { issues: _ })
    ));
    assert!(matches!(
        Limit::new(u32::MAX),
        Err(DomainError::Validation { issues: _ })
    ));
    assert!(matches!(
        conntrack::plan(router, Kind::MaxEntries, None).await,
        Err(DomainError::Validation { issues: _ })
    ));
    assert!(matches!(
        conntrack::plan(router, Kind::LockoutDisable, Some(Limit::new(1)?)).await,
        Err(DomainError::Validation { issues: _ })
    ));

    assert_eq!(fixture.handle().request_count(), before);
    fixture.shutdown().await
}

/// A connection table smaller than the floor would fill with a few clients' connections and
/// drop new ones, kcc's own session included: it is refused before any request, and the
/// floor itself is accepted.
#[tokio::test]
async fn a_connection_table_below_the_floor_is_refused_unsent() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let router = fixture.context();
    let before = fixture.handle().request_count();

    for too_small in [1, MIN_MAX_ENTRIES - 1] {
        let refused = conntrack::plan(router, Kind::MaxEntries, Some(Limit::new(too_small)?)).await;
        assert!(
            matches!(refused, Err(DomainError::Validation { issues: _ })),
            "{too_small}: {refused:?}"
        );
    }

    assert_eq!(fixture.handle().request_count(), before);
    drop(conntrack::plan(router, Kind::MaxEntries, Some(Limit::new(MIN_MAX_ENTRIES)?)).await?);
    fixture.shutdown().await
}

/// The connection counts are read in both captured shapes: 5.1.10 reports the public count
/// only, 5.2.2 the public, private and total counts under `-count` names.
#[tokio::test]
async fn the_connection_counts_are_read_in_both_captured_shapes() -> TestResult {
    let older = Fixture::spawn(Firmware::V5_1).await?;
    let older_state = conntrack::read(older.context()).await?.lockout;
    let older_usage = older_state.and_then(|lockout| lockout.usage);
    assert_eq!(
        older_usage.map(|usage| (usage.public, usage.private, usage.total)),
        Some((Some(0), None, None))
    );
    older.shutdown().await?;

    let newer = Fixture::spawn_with_show(
        Firmware::V5_1,
        [(
            "ip/conntrack/lockout",
            json!({"active": true, "enabled": true, "max-size": 0x4000_u32, "time-left": 7_u8,
                "usage": {"public-count": 3_u8, "private-count": 41_u8, "total-count": 44_u8}}),
        )],
    )
    .await?;
    let newer_state = conntrack::read(newer.context()).await?.lockout;
    let newer_usage = newer_state.and_then(|lockout| lockout.usage);
    assert_eq!(
        newer_usage.map(|usage| (usage.public, usage.private, usage.total)),
        Some((Some(3), Some(41), Some(44)))
    );
    newer.shutdown().await
}

/// A count sent as text is read like a number, and a `usage` member of another kind is not
/// reported without failing the read: the protection's own state still comes through.
#[tokio::test]
async fn a_count_in_text_is_read_and_a_usage_of_another_kind_is_not_reported() -> TestResult {
    let texts = Fixture::spawn_with_show(
        Firmware::V5_1,
        [(
            "ip/conntrack/lockout",
            json!({"usage": {"public-count": "3", "private-count": "41", "total-count": "44"}}),
        )],
    )
    .await?;
    let read = conntrack::read(texts.context()).await?.lockout;
    assert_eq!(
        read.and_then(|lockout| lockout.usage).map(|usage| (
            usage.public,
            usage.private,
            usage.total
        )),
        Some((Some(3), Some(41), Some(44)))
    );
    texts.shutdown().await?;

    for usage in [json!("busy"), json!({"public": 1_u8, "public-count": 2_u8})] {
        let odd = Fixture::spawn_with_show(
            Firmware::V5_1,
            [(
                "ip/conntrack/lockout",
                json!({"active": false, "usage": usage}),
            )],
        )
        .await?;
        let lockout = conntrack::read(odd.context()).await?.lockout;
        assert_eq!(
            lockout.map(|state| (state.active, state.usage)),
            Some((Some(false), None))
        );
        odd.shutdown().await?;
    }
    Ok(())
}
