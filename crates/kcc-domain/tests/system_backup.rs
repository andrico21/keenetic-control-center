//! The configuration backup of KeeneticOS 5.2: its password (a secret) and the restored
//! configuration's commit and reset; the image and the older firmware are in `system_backup/`.

#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    clippy::tests_outside_test_module,
    reason = "integration tests use assertions and a boxed error result"
)]

mod support;

use kcc_app::{permissions::Permission, workflow::WorkflowError};
use kcc_catalog::Risk;
use kcc_domain::{
    DomainError,
    system::backup::{self, CommitError, NO_CONFIGURATION},
};
use kcc_testkit::FaultInjection;
use secrecy::SecretString;

#[path = "system_backup/helpers.rs"]
mod helpers;
#[path = "system_backup/image.rs"]
mod image;

use crate::{
    helpers::{heard, on_5_2, password},
    support::TestResult,
};

/// A password is set only while none is, read back as the status marker, and cleared again; a
/// second set and a second clear are refused before anything is sent.
#[tokio::test]
async fn the_password_is_set_once_and_cleared() -> TestResult {
    let fixture = on_5_2(FaultInjection::default()).await?;
    let router = fixture.context();
    let status = backup::read_status(router).await?;
    assert_eq!(status.password_set, Some(false));
    assert_eq!(status.state.as_deref(), Some(NO_CONFIGURATION));
    assert!(
        matches!(
            backup::plan_password_clear(router).await,
            Err(DomainError::ItemAbsent)
        ),
        "the planner must refuse with the typed error"
    );

    let set = backup::plan_password(router, password()).await?;
    assert_eq!((set.risk, set.permission), (Risk::Write, Permission::Write));
    let mut changes = fixture.changes().await?;
    drop(changes.apply_cli(backup::request(&set)?).await?);
    assert_eq!(backup::read_status(router).await?.password_set, Some(true));

    let lines_before = heard(&fixture).len();
    assert!(
        matches!(
            backup::plan_password(router, password()).await,
            Err(DomainError::ItemExists)
        ),
        "the planner must refuse with the typed error"
    );
    assert_eq!(
        heard(&fixture).len(),
        lines_before,
        "a refused set sends nothing"
    );

    let clear = backup::plan_password_clear(router).await?;
    drop(changes.apply_cli(backup::request(&clear)?).await?);
    assert_eq!(backup::read_status(router).await?.password_set, Some(false));
    drop(changes);
    fixture.shutdown().await?;
    Ok(())
}

/// A password outside its length is refused before anything is sent, on every surface's shared
/// planner.
#[tokio::test]
async fn a_password_outside_its_length_is_refused_unsent() -> TestResult {
    let fixture = on_5_2(FaultInjection::default()).await?;
    let router = fixture.context();
    let before = fixture.handle().request_count();
    for length in [
        0,
        backup::MIN_PASSWORD_CHARS - 1,
        backup::MAX_PASSWORD_CHARS + 1,
    ] {
        let planned = backup::plan_password(router, SecretString::from("p".repeat(length))).await;
        assert!(
            matches!(planned, Err(DomainError::Validation { issues: _ })),
            "{length}"
        );
    }
    assert_eq!(fixture.handle().request_count(), before);
    fixture.shutdown().await?;
    Ok(())
}

/// The password reaches no printable form of the plan or of a failure.
#[tokio::test]
async fn the_password_is_in_no_debug_text() -> TestResult {
    let fixture = on_5_2(FaultInjection::default().silent_noop_path("parse")).await?;
    let router = fixture.context();
    let secret = password();
    let plan = backup::plan_password(router, secret.clone()).await?;
    let mut changes = fixture.changes().await?;
    let outcome = changes.apply_cli(backup::request(&plan)?).await;
    drop(changes);
    let text = format!("{plan:?} {outcome:?}");
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    assert!(
        !text.contains(secrecy::ExposeSecret::expose_secret(&secret)),
        "{text}"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// A router that acknowledges the clear and keeps the password fails the read-back.
#[tokio::test]
async fn a_kept_password_fails_the_clear() -> TestResult {
    let fixture = on_5_2(FaultInjection::default().silent_noop_path("parse")).await?;
    let router = fixture.context();
    assert!(fixture.handle().configure("system backup password set abc"));
    let clear = backup::plan_password_clear(router).await?;
    let mut changes = fixture.changes().await?;
    let outcome = changes.apply_cli(backup::request(&clear)?).await;
    drop(changes);
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// A restored configuration is discarded by the reset and read back as the status returning to
/// no configuration; with nothing restored the reset is refused unsent.
#[tokio::test]
async fn a_restored_configuration_is_reset() -> TestResult {
    let fixture = on_5_2(FaultInjection::default()).await?;
    let router = fixture.context();
    assert!(
        matches!(
            backup::plan_reset(router).await,
            Err(DomainError::ItemAbsent)
        ),
        "the planner must refuse with the typed error"
    );
    fixture.handle().restore_backup("RESTORED");
    let plan = backup::plan_reset(router).await?;
    assert_eq!(
        (plan.risk, plan.permission),
        (Risk::Destructive, Permission::Destructive)
    );
    let mut changes = fixture.changes().await?;
    drop(changes.apply_cli(backup::request(&plan)?).await?);
    drop(changes);
    assert_eq!(
        backup::read_status(router).await?.state.as_deref(),
        Some(NO_CONFIGURATION)
    );
    fixture.shutdown().await?;
    Ok(())
}

/// A router that acknowledges the reset and keeps the restored state fails the read-back.
#[tokio::test]
async fn a_kept_restore_fails_the_reset() -> TestResult {
    let fixture = on_5_2(FaultInjection::default().silent_noop_path("parse")).await?;
    let router = fixture.context();
    fixture.handle().restore_backup("RESTORED");
    let plan = backup::plan_reset(router).await?;
    let mut changes = fixture.changes().await?;
    let outcome = changes.apply_cli(backup::request(&plan)?).await;
    drop(changes);
    assert!(
        matches!(outcome, Err(WorkflowError::VerificationFailed { field: _ })),
        "{outcome:?}"
    );
    fixture.shutdown().await?;
    Ok(())
}

/// The commit needs the router's name typed and a restored configuration; either refusal sends
/// nothing, and a confirmed one restarts the router.
#[tokio::test]
async fn the_commit_needs_the_name_and_a_restored_configuration() -> TestResult {
    let fixture = on_5_2(FaultInjection::default()).await?;
    let router = fixture.context();
    let mut changes = fixture.changes().await?;
    assert!(
        matches!(
            backup::commit(&mut changes, router, "router", "other").await,
            Err(CommitError::ConfirmationMismatch)
        ),
        "the planner must refuse with the typed error"
    );
    assert!(
        matches!(
            backup::commit(&mut changes, router, "router", "router").await,
            Err(CommitError::Domain(DomainError::ItemAbsent))
        ),
        "the planner must refuse with the typed error"
    );
    assert!(
        heard(&fixture).is_empty(),
        "a refused commit sends nothing: {:?}",
        heard(&fixture)
    );
    fixture.handle().restore_backup("RESTORED");
    let done = backup::commit(&mut changes, router, "router", "router").await?;
    drop(done);
    drop(changes);
    assert_eq!(heard(&fixture), ["system backup commit"]);
    fixture.shutdown().await?;
    Ok(())
}
