//! Firmware components, update policy, and rebooting component commits.

use alloc::{collections::BTreeMap, sync::Arc, vec};
use core::{result::Result as CoreResult, time::Duration};

use kcc_app::{
    jobs::{JobError, JobRunner},
    permissions::{Permission, Role},
    registry::{RegistryError, RouterRegistry},
    workflow::{ChangeSet, CliChangeRequest, CliCommand as ValidatedCli, VerificationSpec},
};
use kcc_catalog::{Catalog, Risk};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    ChangeOp, DomainDescriptor, DomainError, DomainId, OperationDescriptor, Result, RouterCtx,
    cli_token, descriptor::operation, planning::validate, request_words::first_argument,
    verification,
};

pub mod auto_update;
pub(crate) mod commit;
mod read;
pub mod sandboxes;

/// One component returned by `components list`.
///
/// The router keys its components by name; a component is installed when the router
/// reports its installed version, never because it is only queued.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct ComponentState {
    /// Component name.
    pub name: Option<String>,
    /// Whether the component is installed.
    pub installed: Option<bool>,
    /// The installed version, when the router reports one (its `installed` member).
    pub version: Option<String>,
    /// The router's `queued` flag, as it reports it; it does not make a component
    /// installed.
    pub queued: Option<bool>,
    /// The router's group of the component.
    pub group: Option<String>,
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Staged component changes.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the public name is the vocabulary the Web, MCP and CLI front ends use"
)]
pub struct PendingComponents {
    /// Components staged for installation.
    pub install: Vec<String>,
    /// Components staged for removal.
    pub remove: Vec<String>,
    /// Unmodelled router fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Structured before/after component-commit progress.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct CommitProgress {
    /// Progress phase.
    pub phase: String,
    /// Firmware title before commit.
    pub before_firmware: Option<String>,
    /// Firmware title after commit, once detected.
    pub after_firmware: Option<String>,
    /// Components before commit.
    pub before_components: Vec<String>,
    /// Components after commit, once detected.
    pub after_components: Vec<String>,
}

/// Component queue action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum QueueAction {
    /// Stage installation.
    Install,
    /// Stage removal.
    Remove,
}

/// Component read inventory.
const READS: &[OperationDescriptor] = &[
    operation("list", "components list", Risk::Read, Permission::Read),
    operation(
        "pending",
        "components preview",
        Risk::Read,
        Permission::Read,
    ),
];

/// Component write inventory.
const WRITES: &[OperationDescriptor] = &[
    operation(
        "check_update",
        "components check-update",
        Risk::Write,
        Permission::Write,
    ),
    operation(
        "install",
        "components install",
        Risk::Write,
        Permission::Write,
    ),
    operation(
        "remove",
        "components remove",
        Risk::Write,
        Permission::Write,
    ),
    operation(
        "commit",
        "components commit",
        Risk::Destructive,
        Permission::Destructive,
    ),
    operation(
        "auto_update_channel",
        "components auto-update channel",
        Risk::Write,
        Permission::Write,
    ),
    operation(
        "auto_update_schedule",
        "components auto-update schedule",
        Risk::Write,
        Permission::Write,
    ),
    operation(
        "auto_update",
        "components auto-update disable",
        Risk::Write,
        Permission::Write,
    ),
];

/// Components domain metadata.
pub const DESCRIPTOR: DomainDescriptor = DomainDescriptor {
    id: DomainId::Components,
    read_ops: READS,
    write_ops: WRITES,
    required_components: &[],
};

/// Reads the installed and available components through `components list`, waiting at
/// most 30 seconds for the router's list.
///
/// # Errors
///
/// Returns an error when a router request fails or the deadline passes
/// ([`DomainError::Rci`]), or when its reply does not decode
/// ([`DomainError::InvalidResponse`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: the command runs in a dedicated router session; dropped mid-way, the session's
// sign-out is left to the handle's drop. Apart from that, it only reads.
#[inline]
#[expect(
    clippy::module_name_repetitions,
    reason = "the read is named after the router list it returns, like the reads of the other domain modules"
)]
pub async fn read_components(router: &RouterCtx) -> Result<Vec<ComponentState>> {
    read::list(router, read::LIST_DEADLINE).await
}

/// Reads the components as [`read_components`] does, waiting at most `deadline`.
///
/// # Errors
///
/// As [`read_components`]; [`kcc_rci::RciError::Timeout`] once `deadline` passes.
// NOT cancel-safe: as `read_components`.
#[inline]
pub async fn read_components_within(
    router: &RouterCtx,
    deadline: Duration,
) -> Result<Vec<ComponentState>> {
    read::list(router, deadline).await
}

/// Reads staged component changes through `components preview`.
///
/// The firmware size alone or a status alone stages nothing; staged changes are the
/// top-level `install` and `remove` lists. Any other answer, an empty one included, is
/// refused rather than read as nothing staged, so a commit never starts on changes kcc
/// could not see.
///
/// # Errors
///
/// Returns an error when a router request fails or its reply is not one kcc understands
/// ([`DomainError::Rci`], [`DomainError::InvalidResponse`], [`DomainError::UnreadableAnswer`]).
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, a single request that stages nothing; cancellation changes nothing on
// the router.
#[inline]
pub async fn read_pending(router: &RouterCtx) -> Result<PendingComponents> {
    read::pending(&router.client).await
}

/// Plans an update-availability check.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_check_update(router: &RouterCtx) -> Result<ChangeOp> {
    plan_cli(router, "components check-update", &json!({}), Risk::Write)
}

/// Plans one component installation or removal queue operation.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_queue(router: &RouterCtx, action: QueueAction, component: &str) -> Result<ChangeOp> {
    cli_token::validate(component)?;
    let path = match action {
        QueueAction::Install => "components install",
        QueueAction::Remove => "components remove",
    };
    plan_cli(router, path, &json!({"component":component}), Risk::Write)
}

/// Plans the automatic-update channel.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_auto_update_channel(router: &RouterCtx, channel: &str) -> Result<ChangeOp> {
    cli_token::validate(channel)?;
    plan_cli(
        router,
        "components auto-update channel",
        &json!({"channel":channel}),
        Risk::Write,
    )
}

/// Plans the automatic-update schedule.
///
/// # Errors
///
/// Returns an error when an argument cannot be one safe router CLI word
/// ([`DomainError::InvalidCliToken`]), or when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
#[inline]
pub fn plan_auto_update_schedule(router: &RouterCtx, schedule: &str) -> Result<ChangeOp> {
    cli_token::validate(schedule)?;
    plan_cli(
        router,
        "components auto-update schedule",
        &json!({"schedule":schedule}),
        Risk::Write,
    )
}

/// Converts a non-terminal component plan into a protected workflow request.
///
/// # Errors
///
/// Returns an error when a reply or a plan does not have the expected shape
/// ([`DomainError::InvalidResponse`]).
#[inline]
pub fn change_request(operation: &ChangeOp) -> Result<CliChangeRequest> {
    let request = operation
        .requests
        .first()
        .ok_or(DomainError::InvalidResponse)?;
    let argument = first_argument(request.value()).and_then(|value| match value {
        Value::String(text) => Some(text.as_str()),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            None
        }
    });
    let line = auto_update::line(&request.path, request.value())?;
    verification::complete(CliChangeRequest::new(
        vec![ValidatedCli::new(line, request.clone())?],
        if matches!(
            request.path.as_str(),
            "components install" | "components remove"
        ) {
            vec![VerificationSpec::collection(
                vec!["components".to_owned(), "preview".to_owned()],
                format!(
                    "/{}",
                    request
                        .path
                        .strip_prefix("components ")
                        .ok_or(DomainError::InvalidResponse)?
                ),
                json!(argument.ok_or(DomainError::InvalidResponse)?),
                true,
            )]
        } else {
            Vec::new()
        },
        operation.permission,
        json!({"operation":request.path}),
    ))
}

/// Starts a confirmed destructive component commit job.
///
/// # Errors
///
/// Returns [`CommitError::Registry`] when the role lacks the destructive permission or the router
/// scope, or the router's information cannot be read; [`CommitError::ConfirmationRequired`] when
/// `confirmed` is false; [`CommitError::Domain`] when the catalog refuses the commit request, its
/// line does not match it, or the pending components cannot be read; and [`CommitError::Job`] when
/// the job cannot be started, for example because another write job runs on the router.
// NOT cancel-safe: once spawned, the commit job (which reboots the router) runs on without its id
// reaching the caller; cancelled inside job start, the router's write-job slot can stay taken.
#[inline]
pub async fn start_commit_job(
    jobs: &Arc<JobRunner>,
    registry: Arc<RouterRegistry>,
    router_name: String,
    role: &Role,
    changes: ChangeSet,
    catalog: &Catalog,
    confirmed: bool,
) -> CoreResult<String, CommitError> {
    commit::start(
        jobs,
        registry,
        router_name,
        role,
        changes,
        catalog,
        confirmed,
    )
    .await
}

/// Component commit start failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CommitError {
    /// The caller did not explicitly confirm rebooting component commit.
    #[error("component commit requires explicit confirmation")]
    ConfirmationRequired,
    /// Domain planning failed.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// Permission or router setup failed.
    #[error(transparent)]
    Registry(#[from] RegistryError),
    /// Job persistence or exclusivity failed.
    #[error(transparent)]
    Job(JobError),
}

/// Plans one catalog-validated component CLI operation.
///
/// # Errors
///
/// Returns an error when the catalog refuses a planned request
/// ([`DomainError::Validation`]).
fn plan_cli(router: &RouterCtx, path: &str, body: &Value, risk: Risk) -> Result<ChangeOp> {
    let validated = validate(router, path, body)?;
    Ok(ChangeOp::new(
        vec![validated],
        Vec::new(),
        risk,
        Permission::Write,
        false,
    ))
}
