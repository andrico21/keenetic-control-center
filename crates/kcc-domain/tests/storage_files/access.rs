//! The permission rows: a row is set for a listed directory and a listed user, read back as
//! the exact row with every neighbour kept, and removed again.

use core::error::Error;

use kcc_app::workflow::WorkflowError;
use kcc_domain::{
    DomainError,
    storage::access::{AccessMode, plan_access_remove, plan_access_set, read_access},
};
use kcc_testkit::{FaultInjection, model::Firmware};

use crate::{
    helpers::{apply, at, heard, operator, viewer},
    support::{Fixture, PROFILES, TestResult},
};

/// The router user the rows are set for.
const USER: &str = "user-1";

/// Starts a router that keeps the user [`USER`].
async fn spawn(firmware: Firmware) -> TestResult<Fixture> {
    let fixture = Fixture::spawn(firmware).await?;
    assert!(
        fixture.handle().configure(&format!("user {USER}")),
        "the fake router keeps the user"
    );
    Ok(fixture)
}

/// A row is set for a user and a directory, and read back as that row.
#[tokio::test]
async fn a_permission_row_is_set_and_read_back() -> TestResult {
    for firmware in PROFILES {
        let fixture = spawn(firmware).await?;
        let plan = plan_access_set(
            fixture.context(),
            "router",
            &operator(),
            (&at("Media0:/docs")?, USER),
            AccessMode::ReadWrite,
        )
        .await?;
        assert!(apply(&fixture, &plan).await?.is_ok(), "{firmware}");
        assert_eq!(
            heard(&fixture),
            [format!("access Media0:/docs {USER} read/write")]
        );
        let rows = read_access(fixture.context()).await?;
        assert_eq!(
            rows.iter()
                .map(|row| (row.directory.as_str(), row.user.as_str(), row.mode.as_str()))
                .collect::<Vec<_>>(),
            [("Media0:/docs", USER, "read/write")]
        );
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The mode words are matched without case, as the catalog does, and a word it does not know
/// is no mode.
#[test]
fn modes_are_matched_without_case() {
    assert_eq!(AccessMode::parse("Read/Write"), Some(AccessMode::ReadWrite));
    assert_eq!(AccessMode::parse("FORBIDDEN"), Some(AccessMode::Forbidden));
    assert_eq!(AccessMode::parse("readwrite"), None);
}

/// A directory, a user or a spelling the router does not list is refused first, and the
/// router hears no line.
#[tokio::test]
async fn unlisted_directories_and_users_are_refused() -> TestResult {
    for firmware in PROFILES {
        let fixture = spawn(firmware).await?;
        let (ctx, role) = (fixture.context(), operator());
        let set = async |directory: &str, user: &str| {
            let path = at(directory)?;
            let planned = plan_access_set(ctx, "router", &role, (&path, user), AccessMode::Read)
                .await
                .map(|_plan| ());
            Ok::<_, Box<dyn Error + Send + Sync>>(planned.map_err(|error| error.to_string()))
        };
        let absent = DomainError::ItemAbsent.to_string();
        assert_eq!(set("Media0:/Docs", USER).await?.err(), Some(absent.clone()));
        assert_eq!(
            set("Media0:/nothing", USER).await?.err(),
            Some(absent.clone())
        );
        assert_eq!(
            set("Media0:/docs", "ADMIN").await?.err(),
            Some(absent.clone())
        );
        assert_eq!(set("Media0:/docs", "nobody").await?.err(), Some(absent));
        assert_eq!(
            set("Media0:/notes.txt", USER).await?.err(),
            Some(DomainError::FileKindMismatch.to_string())
        );
        assert!(matches!(
            plan_access_set(
                ctx,
                "router",
                &viewer(),
                (&at("Media0:/docs")?, USER),
                AccessMode::Read
            )
            .await,
            Err(DomainError::PermissionDenied)
        ));
        assert_eq!(heard(&fixture), Vec::<String>::new());
        fixture.shutdown().await?;
    }
    Ok(())
}

/// The sole row is removed and the node vanishes with it: the read-back accepts that; a row
/// the router does not keep is a typed refusal that sends nothing.
#[tokio::test]
async fn the_sole_row_is_removed_and_an_absent_row_is_refused() -> TestResult {
    for firmware in PROFILES {
        let fixture = spawn(firmware).await?;
        let line = format!("access Media0:/docs {USER} read");
        assert!(fixture.handle().configure(&line));
        let docs = at("Media0:/docs")?;
        let absent =
            plan_access_remove(fixture.context(), "router", &operator(), (&docs, "other")).await;
        assert!(matches!(absent, Err(DomainError::ItemAbsent)));
        let plan =
            plan_access_remove(fixture.context(), "router", &operator(), (&docs, USER)).await?;
        let outcome = apply(&fixture, &plan).await?;
        assert!(outcome.is_ok(), "{firmware}: {outcome:?}");
        assert_eq!(heard(&fixture), [format!("no access Media0:/docs {USER}")]);
        assert_eq!(read_access(fixture.context()).await?.len(), 0);
        fixture.shutdown().await?;
    }
    Ok(())
}

/// A neighbour row that vanishes while a row is set fails the read-back, and a router that
/// acknowledges the line without keeping it does too.
#[tokio::test]
async fn the_read_back_holds_the_neighbours_and_the_row() -> TestResult {
    let fixture = spawn(PROFILES[1]).await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("access Media0:/docs {USER} read"))
    );
    let plan = plan_access_set(
        fixture.context(),
        "router",
        &operator(),
        (&at("Media0:")?, USER),
        AccessMode::Write,
    )
    .await?;
    assert!(
        fixture
            .handle()
            .configure(&format!("no access Media0:/docs {USER}"))
    );
    let outcome = apply(&fixture, &plan).await?;
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// A router that acknowledges the line and keeps the old mode is not a success: the row of
/// the new mode is not there, so the read-back fails.
#[tokio::test]
async fn an_acknowledged_line_that_keeps_the_old_mode_fails_the_read_back() -> TestResult {
    let faults = FaultInjection::default().silent_noop_path("parse");
    for firmware in PROFILES {
        let fixture = Fixture::spawn_with_faults(firmware, faults.clone()).await?;
        assert!(
            fixture.handle().configure(&format!("user {USER}")),
            "the fake router keeps the user"
        );
        assert!(
            fixture
                .handle()
                .configure(&format!("access Media0:/docs {USER} read")),
            "the fake router keeps the row"
        );
        let plan = plan_access_set(
            fixture.context(),
            "router",
            &operator(),
            (&at("Media0:/docs")?, USER),
            AccessMode::ReadWrite,
        )
        .await?;
        let outcome = apply(&fixture, &plan).await?;
        assert!(
            matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
            "{firmware}: {outcome:?}"
        );
        fixture.shutdown().await?;
    }
    Ok(())
}
