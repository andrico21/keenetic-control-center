//! System options planned, applied and removed through the change workflow: caption, CDN,
//! zRAM and the hardware accelerator.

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

use kcc_app::workflow::VerificationSpec;
use kcc_domain::{
    DomainError,
    system::{
        caption,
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

        let on = performance::plan_zram(router, Some(ZramSize::new(50)?)).await?;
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
                .apply_cli(setting::request(
                    &performance::plan_engine(router, engine).await?,
                )?)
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
