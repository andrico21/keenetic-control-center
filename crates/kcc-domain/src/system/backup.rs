//! The configuration backup of KeeneticOS 5.2: its password, its status and the confirmed
//! restart that applies a restored configuration.
//!
//! Evidence (run-11 capture of a NC-1812 on 5.2.2): `show system backup status` answers
//! `{password-set, state}` with the state `NO_CONFIGURATION` when no backup is restored. The
//! catalog (5.2 release notes; no manual documents them yet, no router has been seen to take
//! them) has `system backup password set <password>` with a `no` form, `system backup
//! commit` and `system backup reset`. The password is a secret: it is bound into the command
//! by the secret template, never held in a printable value, and read back only as the
//! status's `password-set` marker, so a password is set only while none is (a second set
//! would leave the marker true before the change, proving nothing): replacing it is clearing
//! it, then setting the new one.
//!
//! Restoring a backup (`copy <image> flash:/backup <password>`) is not offered: the catalog's
//! `copy` takes no password argument.

use core::result::Result as CoreResult;

use kcc_app::{
    permissions::Permission,
    workflow::{
        ChangeSet, CliChangeRequest, CliCommand as ValidatedCli, TerminalCliChangeResult,
        VerificationSpec, WorkflowError, refusal::Refusal,
    },
};
use kcc_catalog::Risk;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::setting::{self, invalid};
use crate::{ChangeOp, DomainError, Result, RouterCtx, lenient, planning::validate, read_show};

/// The status state of a router that holds no restored backup.
pub const NO_CONFIGURATION: &str = "NO_CONFIGURATION";

/// The fewest characters of a backup password kcc sets: the image holds the whole device
/// configuration, and a shorter password protects it badly.
pub const MIN_PASSWORD_CHARS: usize = 8;

/// The most characters of a backup password kcc sets.
pub const MAX_PASSWORD_CHARS: usize = 64;

/// The words of the status read.
const STATUS: [&str; 4] = ["show", "system", "backup", "status"];

/// The backup status, as `show system backup status` answers it.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct Status {
    /// Whether a backup password is set: the router's `password-set`, written `protected` in
    /// kcc's own answers because every answer masks a member named for a password.
    #[serde(
        rename(serialize = "protected", deserialize = "password-set"),
        deserialize_with = "lenient::opt_boolean"
    )]
    pub password_set: Option<bool>,
    /// The restore state: [`NO_CONFIGURATION`] while nothing is restored.
    #[serde(deserialize_with = "lenient::opt_text")]
    pub state: Option<String>,
}

impl Status {
    /// Whether a restored configuration waits for its commit or reset: the router names a state
    /// other than [`NO_CONFIGURATION`] (the restore states are unverified on hardware, so any
    /// named state counts). An absent, empty or blank state is not a name, so it offers
    /// neither discard nor commit.
    #[inline]
    #[must_use]
    pub fn restored(&self) -> bool {
        self.state
            .as_deref()
            .map(str::trim)
            .is_some_and(|state| !state.is_empty() && !state.eq_ignore_ascii_case(NO_CONFIGURATION))
    }
}

/// Reads the backup status, none when the catalog has no such read (firmware before 5.2).
///
/// # Errors
///
/// Returns an error when a router request fails or its reply does not decode
/// ([`DomainError::Rci`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn read(router: &RouterCtx) -> Result<Option<Status>> {
    if router.catalog.lookup(&STATUS.join(" ")).is_none() {
        return Ok(None);
    }
    read_status(router).await.map(Some)
}

/// Reads the backup status.
///
/// # Errors
///
/// As [`read`].
// NOT cancel-safe: see `read`.
#[inline]
pub async fn read_status(router: &RouterCtx) -> Result<Status> {
    read_show(&router.client, &STATUS).await
}

/// The read-back that the status holds `member` (a JSON pointer) as `wanted`.
fn status_holds(member: &str, wanted: Value) -> VerificationSpec {
    VerificationSpec::new(
        STATUS.iter().map(|word| (*word).to_owned()).collect(),
        member.to_owned(),
        wanted,
    )
}

/// The read-back that the status holds `password-set` as `wanted`.
fn marker(wanted: bool) -> VerificationSpec {
    status_holds("/password-set", json!(wanted))
}

/// Plans setting the backup password, read back as the status's marker.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] for a password outside [`MIN_PASSWORD_CHARS`] to
/// [`MAX_PASSWORD_CHARS`] characters, [`DomainError::ItemExists`] when a password is set (clear it
/// first), [`DomainError::InvalidCliToken`] when the password cannot be one safe CLI word,
/// [`DomainError::Validation`] when the catalog lacks the command or refuses the value, and
/// the read's error. Nothing is sent for a refusal.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a read request; cancellation changes nothing on the router.
#[inline]
pub async fn plan_password(router: &RouterCtx, password: SecretString) -> Result<ChangeOp> {
    if !(MIN_PASSWORD_CHARS..=MAX_PASSWORD_CHARS)
        .contains(&password.expose_secret().chars().count())
    {
        return Err(invalid("password"));
    }
    let request = router
        .catalog
        .validate_secret("system backup password set", "password", password)
        .map_err(|issues| DomainError::Validation { issues })?;
    if read_status(router).await?.password_set == Some(true) {
        return Err(DomainError::ItemExists);
    }
    let command = ValidatedCli::from_template(request, "system backup password set {/password}")
        .map_err(|_error| DomainError::InvalidCliToken)?;
    let mut operation = ChangeOp::new(
        Vec::new(),
        vec![marker(true)],
        Risk::Write,
        Permission::Write,
        false,
    );
    operation.push(command);
    Ok(operation)
}

/// Plans clearing the backup password (its `no` form), read back as the status's marker.
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when no password is set (nothing is sent),
/// [`DomainError::Validation`] when the catalog lacks the command, and the read's error.
// NOT cancel-safe: see `plan_password`.
#[inline]
pub async fn plan_password_clear(router: &RouterCtx) -> Result<ChangeOp> {
    let operation = setting::plan(router, "no system backup password set", Permission::Write)?;
    if read_status(router).await?.password_set != Some(true) {
        return Err(DomainError::ItemAbsent);
    }
    Ok(ChangeOp {
        verify: vec![marker(false)],
        ..operation
    })
}

/// Plans discarding the restored configuration, read back as the status returning to
/// [`NO_CONFIGURATION`].
///
/// # Errors
///
/// Returns [`DomainError::ItemAbsent`] when nothing is restored (nothing is sent),
/// [`DomainError::Validation`] when the catalog lacks the command, and the read's error.
// NOT cancel-safe: see `plan_password`.
#[inline]
pub async fn plan_reset(router: &RouterCtx) -> Result<ChangeOp> {
    let validated = validate(router, "system backup reset", &json!({}))?;
    if !read_status(router).await?.restored() {
        return Err(DomainError::ItemAbsent);
    }
    let mut operation = ChangeOp::new(
        Vec::new(),
        vec![status_holds("/state", json!(NO_CONFIGURATION))],
        Risk::Destructive,
        Permission::Destructive,
        false,
    );
    operation.push(ValidatedCli::new(
        "system backup reset".to_owned(),
        validated,
    )?);
    Ok(operation)
}

/// The protected request that sends the line of a planned backup operation.
///
/// # Errors
///
/// Returns [`DomainError::InvalidResponse`] when the plan holds no command.
#[inline]
pub fn request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    setting::request(operation)
}

/// Applies the restored configuration: the router restarts. A confirmation naming the router
/// is required, and a router with nothing restored is refused before anything is sent.
///
/// # Errors
///
/// Returns [`WorkflowError`] when the name does not match, nothing is restored, or the
/// change workflow fails: dispatch or audit.
// NOT cancel-safe: cancelled after the CLI request is sent, the router may already be
// restarting and the restart is unaudited.
#[inline]
pub async fn commit(
    changes: &mut ChangeSet,
    router: &RouterCtx,
    router_name: &str,
    confirm_text: &str,
) -> CoreResult<TerminalCliChangeResult, CommitError> {
    if confirm_text != router_name {
        return Err(CommitError::ConfirmationMismatch);
    }
    let request = commit_request(router)?;
    if !read_status(router).await?.restored() {
        return Err(CommitError::Domain(DomainError::ItemAbsent));
    }
    changes
        .apply_cli(request)
        .await
        .map(TerminalCliChangeResult::from)
        .map_err(CommitError::Workflow)
}

/// The terminal request of the commit line.
///
/// # Errors
///
/// Returns [`DomainError::Validation`] when the catalog lacks the command.
fn commit_request(router: &RouterCtx) -> Result<CliChangeRequest> {
    let validated = validate(router, "system backup commit", &json!({}))?;
    Ok(CliChangeRequest::terminal(
        vec![ValidatedCli::new(
            "system backup commit".to_owned(),
            validated,
        )?],
        Permission::Destructive,
        json!({"operation": "system backup commit"}),
    ))
}

/// Failures of [`commit`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CommitError {
    /// The confirmation did not equal the router name.
    #[error("backup commit confirmation does not match router name")]
    ConfirmationMismatch,
    /// Planning failed.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// Protected execution failed.
    #[error(transparent)]
    Workflow(WorkflowError),
}

impl From<CommitError> for WorkflowError {
    /// The workflow's words for a refused or failed backup commit, through the domain's one
    /// mapping of a domain failure.
    #[inline]
    fn from(error: CommitError) -> Self {
        match error {
            CommitError::ConfirmationMismatch => Self::Refused(Refusal::ConfirmationMismatch),
            CommitError::Domain(domain) => domain.into(),
            CommitError::Workflow(workflow) => workflow,
        }
    }
}
