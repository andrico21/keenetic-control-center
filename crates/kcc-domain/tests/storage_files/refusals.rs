//! A refusal names why, and nothing is sent: no line and no change of the router's files.

use kcc_domain::{
    DomainError,
    storage::file_plan::{plan_copy, plan_erase, plan_mkdir, plan_remove_directory},
};
use kcc_testkit::model::Firmware;

use crate::{
    helpers::{at, heard, operator, viewer},
    support::{Fixture, PROFILES, TestResult, administrator},
};

/// The router, its context and the planned names a refusal test works with.
async fn started(firmware: Firmware) -> TestResult<Fixture> {
    let fixture = Fixture::spawn(firmware).await?;
    assert!(
        fixture.handle().configure("mkdir Media0:/docs/sub"),
        "the fake router makes the directory"
    );
    fixture.handle().plant_file("Media0:/docs/sub/in.txt", "x");
    Ok(fixture)
}

/// `mkdir` and `rmdir` refusals are typed and the router hears no file line.
#[tokio::test]
async fn directory_plans_are_refused_with_a_type_and_send_nothing() -> TestResult {
    for firmware in PROFILES {
        let fixture = started(firmware).await?;
        let (ctx, admin) = (fixture.context(), administrator());
        assert!(matches!(
            plan_mkdir(ctx, "router", &admin, &at("Media0:/docs")?).await,
            Err(DomainError::ItemExists)
        ));
        assert!(matches!(
            plan_mkdir(ctx, "router", &admin, &at("Media0:/DOCS")?).await,
            Err(DomainError::ItemExists)
        ));
        assert!(matches!(
            plan_mkdir(ctx, "router", &viewer(), &at("Media0:/new")?).await,
            Err(DomainError::PermissionDenied)
        ));
        assert!(matches!(
            plan_mkdir(ctx, "router", &admin, &at("Media0:")?).await,
            Err(DomainError::InvalidFilePath)
        ));
        assert!(matches!(
            plan_remove_directory(ctx, "router", &admin, &at("Media0:/docs")?).await,
            Err(DomainError::DirectoryNotEmpty)
        ));
        assert!(matches!(
            plan_remove_directory(ctx, "router", &admin, &at("Media0:/notes.txt")?).await,
            Err(DomainError::FileKindMismatch)
        ));
        assert!(matches!(
            plan_remove_directory(ctx, "router", &admin, &at("Media0:/absent")?).await,
            Err(DomainError::ItemAbsent)
        ));
        assert!(matches!(
            plan_remove_directory(ctx, "router", &operator(), &at("Media0:/Docs")?).await,
            Err(DomainError::ItemAbsent)
        ));
        assert_eq!(heard(&fixture), Vec::<String>::new(), "{firmware}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// `erase` refusals are typed and the router hears no file line.
#[tokio::test]
async fn erase_plans_are_refused_with_a_type_and_send_nothing() -> TestResult {
    for firmware in PROFILES {
        let fixture = started(firmware).await?;
        let (ctx, admin) = (fixture.context(), administrator());
        let notes = at("Media0:/notes.txt")?;
        assert!(matches!(
            plan_erase(ctx, "router", &admin, &notes, false).await,
            Err(DomainError::ConfirmationRequired)
        ));
        assert!(matches!(
            plan_erase(ctx, "router", &operator(), &notes, true).await,
            Err(DomainError::PermissionDenied)
        ));
        assert!(matches!(
            plan_erase(ctx, "router", &admin, &at("Media0:/NOTES.txt")?, true).await,
            Err(DomainError::ItemAbsent)
        ));
        assert!(matches!(
            plan_erase(ctx, "router", &admin, &at("Media0:/docs")?, true).await,
            Err(DomainError::FileKindMismatch)
        ));
        assert!(matches!(
            plan_erase(ctx, "router", &admin, &at("Media0:/absent.txt")?, true).await,
            Err(DomainError::ItemAbsent)
        ));
        assert_eq!(heard(&fixture), Vec::<String>::new(), "{firmware}");
        fixture.shutdown().await?;
    }
    Ok(())
}

/// `copy` refusals are typed and the router hears no file line.
#[tokio::test]
async fn copy_plans_are_refused_with_a_type_and_send_nothing() -> TestResult {
    for firmware in PROFILES {
        let fixture = started(firmware).await?;
        let (ctx, admin) = (fixture.context(), administrator());
        let notes = at("Media0:/notes.txt")?;
        let copies = [
            (&notes, "Media0:/docs", DomainError::FileKindMismatch),
            (&notes, "Media0:/NOTES.txt", DomainError::ItemExists),
            (&notes, "Media0:/Docs", DomainError::ItemExists),
            (&notes, "Media0:/notes.txt", DomainError::ItemExists),
            (&notes, "Media0:", DomainError::InvalidFilePath),
        ];
        for (source, destination, expected) in copies {
            let outcome = plan_copy(ctx, "router", &admin, (source, &at(destination)?), true).await;
            assert_eq!(
                outcome.map(|_plan| ()).map_err(|error| error.to_string()),
                Err(expected.to_string()),
                "{destination}"
            );
        }
        for (source, expected) in [
            ("Media0:/docs", DomainError::FileKindMismatch),
            ("Media0:/missing", DomainError::ItemAbsent),
        ] {
            let outcome = plan_copy(
                ctx,
                "router",
                &admin,
                (&at(source)?, &at("Media0:/x")?),
                true,
            )
            .await;
            assert_eq!(
                outcome.map(|_plan| ()).map_err(|error| error.to_string()),
                Err(expected.to_string()),
                "{source}"
            );
        }
        let readme = at("Media0:/docs/readme.txt")?;
        fixture.handle().plant_file("Media0:/same.txt", "abcdef");
        for destination in ["Media0:/notes.txt", "Media0:/same.txt"] {
            let outcome =
                plan_copy(ctx, "router", &admin, (&readme, &at(destination)?), true).await;
            assert!(
                matches!(outcome, Err(DomainError::ItemExists)),
                "a listed destination is refused: {destination}"
            );
        }
        let target = at("Media0:/x")?;
        assert!(matches!(
            plan_copy(ctx, "router", &admin, (&readme, &target), false).await,
            Err(DomainError::ConfirmationRequired)
        ));
        assert!(matches!(
            plan_copy(ctx, "router", &operator(), (&readme, &target), true).await,
            Err(DomainError::PermissionDenied)
        ));
        assert_eq!(heard(&fixture), Vec::<String>::new(), "{firmware}");
        fixture.shutdown().await?;
    }
    Ok(())
}
