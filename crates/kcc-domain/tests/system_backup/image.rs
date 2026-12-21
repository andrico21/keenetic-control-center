//! The image written to user storage, and firmware that has no backup.

use kcc_app::permissions::{Permission, Role};
use kcc_catalog::Risk;
use kcc_domain::{DomainError, storage::backup_image, system::backup};
use kcc_testkit::FaultInjection;

use crate::{
    helpers::{at, heard, on_5_2, password},
    support::{Fixture, PROFILES, TestResult, administrator},
};

/// The image is written to a new name on user storage and read back from its listing; it needs
/// a password, a name the directory does not list and `Write`.
#[tokio::test]
async fn the_image_is_written_to_user_storage() -> TestResult {
    let fixture = on_5_2(FaultInjection::default()).await?;
    let router = fixture.context();
    let target = at("Media0:/backup.bin")?;
    let before = heard(&fixture).len();
    assert!(
        matches!(
            backup_image::plan(router, "router", &administrator(), &target).await,
            Err(DomainError::BackupPasswordRequired)
        ),
        "the planner must refuse with the typed error"
    );
    assert_eq!(
        heard(&fixture).len(),
        before,
        "nothing is sent without a password"
    );

    assert!(fixture.handle().configure("system backup password set abc"));
    let viewer = Role::new(
        "viewer".to_owned(),
        [Permission::Read],
        vec!["*".to_owned()],
    );
    assert!(
        matches!(
            backup_image::plan(router, "router", &viewer, &target).await,
            Err(DomainError::PermissionDenied)
        ),
        "the planner must refuse with the typed error"
    );
    assert!(
        matches!(
            backup_image::plan(router, "router", &administrator(), &at("flash:/x")?).await,
            Err(DomainError::SystemFile)
        ),
        "the planner must refuse with the typed error"
    );
    let plan = backup_image::plan(router, "router", &administrator(), &target).await?;
    assert_eq!(
        (plan.risk, plan.permission),
        (Risk::Write, Permission::Write)
    );
    let mut changes = fixture.changes().await?;
    drop(
        changes
            .apply_cli(backup_image::change_request(&plan)?)
            .await?,
    );
    drop(changes);
    assert_eq!(
        heard(&fixture).last().map(String::as_str),
        Some("copy flash:/backup Media0:/backup.bin")
    );
    assert!(fixture.handle().file_listed("Media0:/backup.bin"));
    assert!(
        matches!(
            backup_image::plan(router, "router", &administrator(), &target).await,
            Err(DomainError::ItemExists)
        ),
        "the planner must refuse with the typed error"
    );
    assert!(
        matches!(
            backup_image::plan(
                router,
                "router",
                &administrator(),
                &at("Media0:/BACKUP.bin")?
            )
            .await,
            Err(DomainError::ItemExists)
        ),
        "the planner must refuse with the typed error"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// Firmware before 5.2 has no backup status: the read is none and the password plan is
/// refused before any request.
#[tokio::test]
async fn firmware_before_5_2_has_no_backup() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let router = fixture.context();
        assert!(backup::read(router).await?.is_none(), "{firmware}");
        let before = fixture.handle().request_count();
        assert!(
            matches!(
                backup::plan_password(router, password()).await,
                Err(DomainError::Validation { issues: _ })
            ),
            "{firmware}"
        );
        assert!(
            matches!(
                backup::plan_reset(router).await,
                Err(DomainError::Validation { issues: _ })
            ),
            "the planner must refuse with the typed error"
        );
        assert_eq!(fixture.handle().request_count(), before, "{firmware}");
        fixture.shutdown().await?;
    }
    Ok(())
}
