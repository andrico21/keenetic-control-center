//! `mkdir`, `erase` and `copy` change the router's files and are read back from the listing.

use kcc_app::workflow::WorkflowError;
use kcc_domain::storage::file_plan::{plan_copy, plan_erase, plan_mkdir, plan_remove_directory};
use kcc_testkit::FaultInjection;

use crate::{
    helpers::{apply, at, heard},
    support::{Fixture, PROFILES, TestResult, administrator},
};

/// A directory is made below a listed one, sent as one `mkdir` line and read back.
#[tokio::test]
async fn a_directory_is_made_and_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let plan = plan_mkdir(
            fixture.context(),
            "router",
            &administrator(),
            &at("Media0:/new")?,
        )
        .await?;
        assert!(apply(&fixture, &plan).await?.is_ok(), "{firmware}");
        assert_eq!(heard(&fixture), ["mkdir Media0:/new"]);
        assert!(fixture.handle().file_listed("Media0:/new"));
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The removal of a made directory is the same permission, and it is read back.
#[tokio::test]
async fn an_empty_directory_is_removed_again() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        assert!(fixture.handle().configure("mkdir Media0:/new"));
        let plan = plan_remove_directory(
            fixture.context(),
            "router",
            &administrator(),
            &at("Media0:/new")?,
        )
        .await?;
        assert!(apply(&fixture, &plan).await?.is_ok(), "{firmware}");
        assert_eq!(heard(&fixture), ["erase Media0:/new"]);
        assert!(!fixture.handle().file_listed("Media0:/new"));
        fixture.shutdown().await?;
    }
    Ok(())
}

/// Erasing the only row of a directory leaves it listing nothing: the read-back accepts that
/// answer, and still fails while the file is listed.
#[tokio::test]
async fn the_sole_file_of_a_directory_is_erased_and_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let plan = plan_erase(
            fixture.context(),
            "router",
            &administrator(),
            &at("Media0:/docs/readme.txt")?,
            true,
        )
        .await?;
        assert!(apply(&fixture, &plan).await?.is_ok(), "{firmware}");
        assert_eq!(heard(&fixture), ["erase Media0:/docs/readme.txt"]);
        assert!(fixture.handle().file_listed("Media0:/docs"));
        assert!(!fixture.handle().file_listed("Media0:/docs/readme.txt"));
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A file with a neighbour is erased alone.
#[tokio::test]
async fn erasing_a_file_leaves_its_neighbours() -> TestResult {
    let fixture = Fixture::spawn(PROFILES[1]).await?;
    fixture.handle().plant_file("Media0:/docs/other.txt", "o");
    let plan = plan_erase(
        fixture.context(),
        "router",
        &administrator(),
        &at("Media0:/docs/readme.txt")?,
        true,
    )
    .await?;
    let outcome = apply(&fixture, &plan).await?;
    assert!(outcome.is_ok(), "{outcome:?}");
    assert!(fixture.handle().file_listed("Media0:/docs/other.txt"));
    fixture.shutdown().await?;
    Ok(())
}

/// A copy to a new name is read back with the source's size.
#[tokio::test]
async fn a_file_is_copied_and_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = Fixture::spawn(firmware).await?;
        let source = at("Media0:/docs/readme.txt")?;
        let plan = plan_copy(
            fixture.context(),
            "router",
            &administrator(),
            (&source, &at("Media0:/docs/copy.txt")?),
            true,
        )
        .await?;
        assert!(apply(&fixture, &plan).await?.is_ok(), "{firmware}");
        assert_eq!(
            fixture
                .handle()
                .file_text("Media0:/docs/copy.txt")
                .as_deref(),
            Some("hello\n")
        );
        assert_eq!(
            heard(&fixture),
            ["copy Media0:/docs/readme.txt Media0:/docs/copy.txt"]
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The read-back row of a copy holds the source's size: a file of another size at the
/// destination is not a success.
#[tokio::test]
async fn a_copy_read_back_fails_on_a_destination_of_another_size() -> TestResult {
    let faults = FaultInjection::default().silent_noop_path("parse");
    let fixture = Fixture::spawn_with_faults(PROFILES[1], faults).await?;
    let plan = plan_copy(
        fixture.context(),
        "router",
        &administrator(),
        (&at("Media0:/notes.txt")?, &at("Media0:/m.txt")?),
        true,
    )
    .await?;
    fixture.handle().plant_file("Media0:/m.txt", "x");
    let outcome = apply(&fixture, &plan).await?;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// A router that acknowledges the line and does nothing is not a success: each change fails
/// its read-back.
#[tokio::test]
async fn an_acknowledged_line_that_changed_nothing_fails_the_read_back() -> TestResult {
    let faults = || FaultInjection::default().silent_noop_path("parse");
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_faults(firmware, faults()).await?;
        let admin = administrator();
        let made = plan_mkdir(fixture.context(), "router", &admin, &at("Media0:/new")?).await?;
        let erased = plan_erase(
            fixture.context(),
            "router",
            &admin,
            &at("Media0:/notes.txt")?,
            true,
        )
        .await?;
        let copied = plan_copy(
            fixture.context(),
            "router",
            &admin,
            (&at("Media0:/notes.txt")?, &at("Media0:/copy.txt")?),
            true,
        )
        .await?;
        for (label, plan) in [("mkdir", made), ("erase", erased), ("copy", copied)] {
            let outcome = apply(&fixture, &plan).await?;
            assert!(
                matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
                "{firmware} {label}: {outcome:?}"
            );
        }
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A line the router refuses fails the change and leaves the files as they were: nothing is
/// made, erased or copied, and a permission row is not set.
#[tokio::test]
async fn a_refused_line_changes_nothing() -> TestResult {
    for firmware in PROFILES {
        let faults = FaultInjection::default()
            .fail_parse_matching("mkdir ", 1)
            .fail_parse_matching("erase ", 1)
            .fail_parse_matching("copy ", 1);
        let fixture = Fixture::spawn_with_faults(firmware, faults).await?;
        let admin = administrator();
        let made = plan_mkdir(fixture.context(), "router", &admin, &at("Media0:/new")?).await?;
        let erased = plan_erase(
            fixture.context(),
            "router",
            &admin,
            &at("Media0:/notes.txt")?,
            true,
        )
        .await?;
        let copied = plan_copy(
            fixture.context(),
            "router",
            &admin,
            (&at("Media0:/notes.txt")?, &at("Media0:/copy.txt")?),
            true,
        )
        .await?;
        for (label, plan) in [("mkdir", made), ("erase", erased), ("copy", copied)] {
            assert!(apply(&fixture, &plan).await?.is_err(), "{firmware} {label}");
        }
        let handle = fixture.handle();
        assert!(!handle.file_listed("Media0:/new"), "{firmware}");
        assert!(handle.file_listed("Media0:/notes.txt"), "{firmware}");
        assert!(!handle.file_listed("Media0:/copy.txt"), "{firmware}");
        fixture.shutdown().await?;
    }
    Ok(())
}
