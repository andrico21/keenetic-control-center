//! Roles, paths and the lines the router heard.

use kcc_app::{
    permissions::{Permission, Role},
    workflow::WorkflowError,
};
use kcc_domain::{ChangeOp, storage, storage::path::FilePath};

use crate::support::{Fixture, TestResult};

/// A role with every permission but `Destructive`.
pub(crate) fn operator() -> Role {
    Role::new(
        "operator".to_owned(),
        Permission::ALL
            .into_iter()
            .filter(|permission| *permission != Permission::Destructive),
        vec!["*".to_owned()],
    )
}

/// A role that may only read.
pub(crate) fn viewer() -> Role {
    Role::new(
        "viewer".to_owned(),
        [Permission::Read],
        vec!["*".to_owned()],
    )
}

/// The path `text`.
pub(crate) fn at(text: &str) -> TestResult<FilePath> {
    Ok(FilePath::parse(text)?)
}

/// Applies `operation` through the protected workflow: `Ok` when it was sent and read back.
pub(crate) async fn apply(
    fixture: &Fixture,
    operation: &ChangeOp,
) -> TestResult<Result<bool, WorkflowError>> {
    let mut changes = fixture.changes().await?;
    let outcome = changes
        .apply_cli(storage::change_request(operation)?)
        .await
        .map(|done| done.unsaved);
    Ok(outcome)
}

/// Every file manager line the router heard, in order.
pub(crate) fn heard(fixture: &Fixture) -> Vec<String> {
    fixture
        .commands_sent()
        .into_iter()
        .filter(|line| {
            ["mkdir ", "erase ", "copy ", "access ", "no access "]
                .iter()
                .any(|word| line.starts_with(word))
        })
        .collect()
}

/// How many times the router was asked `command` (`ls`, `more`).
pub(crate) fn asked(fixture: &Fixture, command: &str) -> usize {
    let path = format!("/rci/{command}");
    fixture
        .handle()
        .request_log()
        .iter()
        .filter(|record| record.path() == path)
        .count()
}
