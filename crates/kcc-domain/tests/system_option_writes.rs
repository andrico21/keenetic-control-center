//! System options planned, applied and removed through the change workflow: caption, CDN,
//! zRAM, hardware accelerator and conntrack limits.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

extern crate alloc;

mod support;

use alloc::sync::Arc;

use kcc_app::{permissions::Permission, workflow::VerificationSpec};
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    system::{
        caption,
        conntrack::{self, Kind, Limit},
        performance::{self, CdnMode, Engine, ZramSize},
        setting,
    },
};
use kcc_testkit::model::Firmware;

use crate::support::{Fixture, PROFILES, TestResult};

/// The fields of the read-backs of a plan: the line that must be there or gone, then the
/// neighbour lines that must stay.
fn neighbours(verify: &[VerificationSpec]) -> Vec<String> {
    verify.iter().map(|spec| spec.field.clone()).collect()
}

/// A caption template is set and read back, returned to the default through the reset, and a
/// second reset is refused because there is nothing to return.
#[tokio::test]
async fn the_caption_is_set_and_returned_to_the_default() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let mut changes = fixture.changes().await?;

        let set = caption::plan(router, caption::Template::Product)?;
        let applied = changes.apply_cli(setting::request(&set)?).await?;
        assert!(applied.unsaved, "{firmware}");
        assert_eq!(
            caption::read(router).await?.template.as_deref(),
            Some("product")
        );

        let reset = caption::plan_reset(router).await?;
        drop(changes.apply_cli(setting::request(&reset)?).await?);
        assert_eq!(
            caption::read(router).await?.template.as_deref(),
            Some("default"),
            "{firmware}"
        );
        assert!(
            matches!(
                caption::plan_reset(router).await,
                Err(DomainError::ItemAbsent)
            ),
            "a caption at its default has nothing to remove ({firmware})"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The CDN mode is a 5.1 command: older firmware refuses it before any request.
#[tokio::test]
async fn the_cdn_mode_is_set_on_5_1_and_refused_unsent_before() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let before = fixture.handle().request_count();
        let planned = performance::plan_cdn(router, CdnMode::NonLocal);
        if firmware == Firmware::V4_3 {
            assert!(matches!(
                planned,
                Err(DomainError::Validation { issues: _ })
            ));
            assert_eq!(fixture.handle().request_count(), before);
        } else {
            let mut changes = fixture.changes().await?;
            drop(changes.apply_cli(setting::request(&planned?)?).await?);
            assert_eq!(
                performance::read(router).await?.cdn.as_deref(),
                Some("non-local")
            );
            drop(changes);
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// zRAM is switched on with a size, read back, switched off, and a second removal is refused.
#[tokio::test]
async fn zram_is_switched_on_and_off_and_a_second_removal_is_refused() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        let mut changes = fixture.changes().await?;
        assert!(matches!(
            performance::plan_zram_removal(router).await,
            Err(DomainError::ItemAbsent)
        ));

        let on = performance::plan_zram(router, Some(ZramSize::new(50)?))?;
        drop(changes.apply_cli(setting::request(&on)?).await?);
        let read = performance::read(router).await?;
        assert_eq!(read.zram.enabled, Some(true), "{firmware}");
        assert_eq!(read.zram.size, Some(50), "{firmware}");

        let off = performance::plan_zram_removal(router).await?;
        drop(changes.apply_cli(setting::request(&off)?).await?);
        assert_eq!(
            performance::read(router).await?.zram.enabled,
            Some(false),
            "{firmware}"
        );
        drop(changes);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A zRAM size of zero, or past the router's number range, is refused before any request.
#[test]
fn a_zram_size_outside_its_bound_is_refused() -> TestResult {
    assert!(matches!(
        ZramSize::new(0),
        Err(DomainError::Validation { issues: _ })
    ));
    assert!(matches!(
        ZramSize::new(u32::MAX),
        Err(DomainError::Validation { issues: _ })
    ));
    assert_eq!(
        serde_json::to_value(ZramSize::new(1)?)?,
        serde_json::json!(1_u32)
    );
    Ok(())
}

/// Removing one accelerator engine leaves the other: the plan names the neighbour that must
/// stay, and a router that took both is caught by that check.
#[tokio::test]
async fn removing_one_engine_must_leave_the_other_configured() -> TestResult {
    let fixture = Fixture::spawn(Firmware::V5_1).await?;
    let router = fixture.context();
    let mut changes = fixture.changes().await?;
    for engine in Engine::ALL {
        drop(
            changes
                .apply_cli(setting::request(&performance::plan_engine(
                    router, engine,
                )?)?)
                .await?,
        );
    }

    let removal = performance::plan_engine_removal(router, Engine::Hardware).await?;
    assert_eq!(
        neighbours(&removal.verify),
        ["ppe hardware", "ppe software"],
        "the engine's own line must be gone and the other one must stay"
    );
    drop(changes.apply_cli(setting::request(&removal)?).await?);
    assert_eq!(performance::read(router).await?.engines, ["software"]);

    // A router that also dropped the neighbour fails the neighbour's check, not the engine's.
    assert!(fixture.handle().configure("no ppe software"));
    let client = Arc::clone(&router.client);
    let mut failed = Vec::new();
    for spec in &removal.verify {
        if spec.check(&client).await.is_err() {
            failed.push(spec.field.clone());
        }
    }
    assert_eq!(failed, ["ppe software"]);

    assert!(matches!(
        performance::plan_engine_removal(router, Engine::Hardware).await,
        Err(DomainError::ItemAbsent)
    ));
    drop(changes);
    fixture.shutdown().await
}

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
                    .apply_cli(setting::request(&conntrack::plan(router, kind, value)?)?)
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
            .apply_cli(setting::request(&conntrack::plan(
                router,
                Kind::MaxEntries,
                Some(Limit::new(1_000)?),
            )?)?)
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
        conntrack::plan(router, Kind::MaxEntries, None),
        Err(DomainError::Validation { issues: _ })
    ));
    assert!(matches!(
        conntrack::plan(router, Kind::LockoutDisable, Some(Limit::new(1)?)),
        Err(DomainError::Validation { issues: _ })
    ));

    assert_eq!(fixture.handle().request_count(), before);
    fixture.shutdown().await
}
