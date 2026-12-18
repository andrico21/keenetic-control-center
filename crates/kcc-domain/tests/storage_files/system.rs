//! System volumes and firmware files are refused by `erase` and `copy`, before any request.

use kcc_domain::{
    DomainError,
    storage::file_plan::{plan_copy, plan_erase, plan_remove_directory},
};

use crate::{
    helpers::{at, heard},
    support::{Fixture, PROFILES, TestResult, administrator},
};

/// Paths the rule refuses as `erase` targets and `copy` sides: a volume `show media` does not
/// list, a case variant of the listed one, and firmware names in every hostile spelling.
const PROTECTED: [&str; 12] = [
    "flash:/startup-config",
    "flash:/notes.txt",
    "Media1:/notes.txt",
    "MEDIA0:/notes.txt",
    "media0:/notes.txt",
    "Media0:/startup-config",
    "Media0:/Startup-Config",
    "Media0:/startup-config.",
    "Media0:/docs/running-config.bak",
    "Media0:/default-config",
    "Media0:/firmware/old.txt",
    "Media0:/Firmware.bin",
];

/// Every protected path is refused as an erase target and as either side of a copy, and the
/// router is asked for nothing but a `show media` read and no file line is sent.
#[tokio::test]
async fn erase_and_copy_refuse_system_volumes_and_firmware_names() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let (ctx, admin) = (fixture.context(), administrator());
        fixture
            .handle()
            .plant_file("Media0:/startup-config", "config\n");
        fixture
            .handle()
            .plant_file("Media0:/Startup-Config", "config\n");
        let notes = at("Media0:/notes.txt")?;
        for text in PROTECTED {
            let path = at(text)?;
            assert!(
                matches!(
                    plan_erase(ctx, "router", &admin, &path, true).await,
                    Err(DomainError::SystemFile)
                ),
                "erase {text}"
            );
            assert!(
                matches!(
                    plan_copy(ctx, "router", &admin, (&notes, &path), true).await,
                    Err(DomainError::SystemFile)
                ),
                "copy to {text}"
            );
            assert!(
                matches!(
                    plan_copy(ctx, "router", &admin, (&path, &at("Media0:/x")?), true).await,
                    Err(DomainError::SystemFile)
                ),
                "copy from {text}"
            );
            assert!(
                matches!(
                    plan_remove_directory(ctx, "router", &admin, &path).await,
                    Err(DomainError::SystemFile)
                ),
                "erase directory {text}"
            );
        }
        assert_eq!(heard(&fixture), Vec::<String>::new(), "{firmware}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A file of a listed medium with an ordinary name still plans, so the rule is not a blanket
/// refusal.
#[tokio::test]
async fn a_user_file_of_a_listed_medium_still_plans() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[0]).await?;
    let (ctx, admin) = (fixture.context(), administrator());
    let notes = at("Media0:/notes.txt")?;
    let _erase = plan_erase(ctx, "router", &admin, &notes, true).await?;
    let copy = (&notes, &at("Media0:/copy.txt")?);
    let _copy = plan_copy(ctx, "router", &admin, copy, true).await?;
    fixture.shutdown().await?;
    Ok(())
}
