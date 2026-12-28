//! Leased, catalog-validated, backed-up, verified router changes.
#![expect(
    clippy::pub_use,
    reason = "the command and replay types are part of the workflow public facade"
)]

extern crate alloc;

use alloc::{collections::BTreeMap, sync::Arc};
use core::{fmt, slice, time::Duration};
use std::{
    sync::{Mutex as SyncMutex, PoisonError},
    time::SystemTime,
};

use kcc_catalog::{Catalog, HttpMethod, Risk, SecretValue, ValidatedRequest, ValidationIssue};
use kcc_rci::{
    ConfigKind, RciBody, RciClient, RciError, RciPath, RciResponse, RouterUrl, SecretBytes,
    auth::Credentials, capabilities::SystemMode, engine::batch::BatchError,
};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Serialize;
use serde_json::{Value, json};

#[path = "workflow_batch.rs"]
mod batch;
#[path = "workflow_cli.rs"]
mod cli;
#[path = "workflow_credential.rs"]
mod credential;
#[path = "workflow_fail_safe.rs"]
pub mod fail_safe;
#[path = "workflow_listing.rs"]
mod listing;
#[path = "workflow_output.rs"]
mod output;
#[path = "workflow_receipts.rs"]
mod receipts;
#[path = "workflow_recovery.rs"]
mod recovery;
#[path = "workflow_refusal.rs"]
pub mod refusal;
#[path = "workflow_replay.rs"]
mod replay;
#[path = "workflow_rows.rs"]
mod rows;
#[path = "workflow_verify.rs"]
mod verification;
#[path = "workflow_write_cause.rs"]
pub mod write_cause;
pub use cli::command::{CliCommand, SecretCommandError};
pub use credential::reports_account_passwords;
pub use replay::{ReplayCompletionError, ReplayOutcome, ReplayPolicy, ReplayResult};
use tokio::{
    sync::Mutex,
    time::{Instant, sleep},
};

use self::{credential::Baseline, receipts::Receipts, recovery::Refresh, write_cause::Written};
use crate::{
    accounts::{Clock as _, SystemClock},
    audit::{
        Actor, AuditError, AuditEvent, AuditLog,
        receipt::{AuditReceipt, Pending},
        request_id,
    },
    backups::{BackupError, BackupStore},
    blocking,
    brackets::{BracketGuard, Brackets},
    permissions::{Permission, Role},
    persist::{StateError, StateLock, StateStore},
    registry::{RegistryError, RouterRegistry, authorize},
    saved_state::{self, SavedState},
};

/// Maximum interval in which one automatic pre-change backup is reused.
pub const BACKUP_WINDOW: Duration = Duration::from_mins(30);
/// Maximum time to wait for an explicit save or commit to settle.
pub const SAVE_TIMEOUT: Duration = Duration::from_secs(30);

/// Router last-change identity used for optimistic concurrency checks.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct LastChange {
    /// Running-configuration checksum.
    pub checksum: String,
    /// Last-changing router agent.
    pub agent: String,
    /// Last-changing router user.
    pub user: String,
    /// Raw fail-safe state.
    pub fail_safe: Value,
}

impl LastChange {
    /// Creates a last-change identity.
    #[inline]
    #[must_use]
    pub const fn new(checksum: String, agent: String, user: String, fail_safe: Value) -> Self {
        Self {
            checksum,
            agent,
            user,
            fail_safe,
        }
    }
}

/// One read-back expectation.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct VerificationSpec {
    /// Optional named collection row selected before reading `field`.
    pub row: Option<(String, Value)>,
    /// RCI resource path segments.
    pub path: Vec<String>,
    /// JSON pointer within the decoded response.
    pub field: String,
    /// Expected value at `field`.
    pub expected: Value,
    /// Optional secret-safe presence or byte-length check.
    pub predicate: Option<PresencePredicate>,
    /// The members that name a row of the collection, for
    /// [`PresencePredicate::Lacks`]: every row must carry them to be read as another row;
    /// empty means every member `expected` names with a value.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub key: Vec<String>,
}

/// Read-back checks that never compare secret material.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum PresencePredicate {
    /// A named configuration credential has a bounded nonempty protected payload.
    ConfigSecret,
    /// A named configuration credential has a bounded nonempty protected payload that
    /// differs from the one stored before the write, when one was stored.
    ConfigSecretReplaced,
    /// A router account's password, read back as [`PresencePredicate::ConfigSecretReplaced`]
    /// is. A router that reports no account password at all (KeeneticOS 5.2.2) leaves
    /// nothing to read, so its acceptance of the command stands, marked unverified.
    ConfigAccountPassword,
    /// The canonical running configuration contains the expected CLI token sequence.
    ConfigCommand,
    /// The canonical running configuration excludes the expected CLI token sequence.
    ConfigCommandAbsent,
    /// The field is absent from a successfully read configuration object.
    Absent,
    /// The field is absent from a successfully read configuration object, or holds the expected
    /// value: the read-back of a setting returned to a default that the router may list or
    /// leave out.
    AbsentOr,
    /// The selected collection contains the expected non-secret fields.
    Contains,
    /// The selected collection has a row containing the non-secret fields of at least one
    /// object in the expected array, for a resource whose firmware lines name the same
    /// field differently.
    ContainsAny,
    /// The readable collection contains no row matching the expected non-secret fields.
    Excludes,
    /// The selected collection has a row holding the expected non-secret fields, where a
    /// field expected as `null` is one the row must not have (or holds as `null`): the
    /// row of a setting whose unnamed optional arguments are unset.
    Holds,
    /// The selected collection has a row holding the expected non-secret fields whose secret
    /// `member` the router reports as set, a non-empty string or a true marker: the
    /// read-back of a credential that a configuration row shows, never compared or kept.
    HoldsSecret {
        /// The secret member of the row.
        member: &'static str,
    },
    /// The selected collection has no row holding the expected non-secret fields by the
    /// [`PresencePredicate::Holds`] rule, or the collection is missing from the
    /// configuration object the router returned: the read-back of one removed row. It
    /// fails closed: every row must be an object carrying the spec's key members, and each
    /// field expected with a value it holds must be of the same JSON kind, or the
    /// collection does not show the row is gone.
    Lacks,
    /// The pointer exists and is not null.
    Present,
    /// The pointer contains a nonempty string.
    NonEmpty,
    /// The pointer holds the `fail-safe` object of `show last-change`, which reports an
    /// armed timer ([`fail_safe::armed`]); an object that does not say is not armed.
    FailSafeArmed,
    /// The pointer holds the `fail-safe` object of `show last-change`, which reports a
    /// timer that is off ([`fail_safe::armed`]); an object that does not say is not off.
    FailSafeDisarmed,
    /// String byte length is inside an inclusive range.
    LengthRange {
        /// Inclusive lower bound.
        minimum: usize,
        /// Inclusive upper bound.
        maximum: usize,
    },
    /// A true presence marker, or a string with an inclusive byte-length range.
    MarkerOrLengthRange {
        /// Inclusive lower bound when the router returns a string.
        minimum: usize,
        /// Inclusive upper bound when the router returns a string.
        maximum: usize,
    },
}

impl VerificationSpec {
    /// Matches a non-secret row in a readable collection, independently of row order.
    #[inline]
    #[must_use]
    pub const fn collection(
        path: Vec<String>,
        field: String,
        expected: Value,
        present: bool,
    ) -> Self {
        Self {
            row: None,
            key: Vec::new(),
            path,
            field,
            expected,
            predicate: Some(if present {
                PresencePredicate::Contains
            } else {
                PresencePredicate::Excludes
            }),
        }
    }

    /// Matches a non-secret row that contains the fields of at least one of `alternatives`,
    /// independently of row order.
    #[inline]
    #[must_use]
    pub const fn collection_any(
        path: Vec<String>,
        field: String,
        alternatives: Vec<Value>,
    ) -> Self {
        Self {
            row: None,
            key: Vec::new(),
            path,
            field,
            expected: Value::Array(alternatives),
            predicate: Some(PresencePredicate::ContainsAny),
        }
    }

    /// Matches a non-secret row holding the fields of `expected`, where a field expected
    /// as `null` must be missing from the row, independently of row order.
    #[inline]
    #[must_use]
    pub const fn holding(path: Vec<String>, field: String, expected: Value) -> Self {
        Self {
            row: None,
            key: Vec::new(),
            path,
            field,
            expected,
            predicate: Some(PresencePredicate::Holds),
        }
    }

    /// Matches a row holding the non-secret fields of `expected` whose secret `member` the
    /// router reports as set, independently of row order; the member's value is never read.
    #[inline]
    #[must_use]
    pub const fn holding_secret(
        path: Vec<String>,
        field: String,
        expected: Value,
        member: &'static str,
    ) -> Self {
        Self {
            row: None,
            key: Vec::new(),
            path,
            field,
            expected,
            predicate: Some(PresencePredicate::HoldsSecret { member }),
        }
    }

    /// Matches when no non-secret row holds the fields of `expected` (a field expected as
    /// `null` must be missing), or when the collection is missing from the configuration
    /// object the router returned. A row that is not an object carrying the key members
    /// (see [`VerificationSpec::keyed`]), or holding a field expected with a value as a
    /// value of another JSON kind, fails the match.
    #[inline]
    #[must_use]
    pub const fn lacking(path: Vec<String>, field: String, expected: Value) -> Self {
        Self {
            row: None,
            key: Vec::new(),
            path,
            field,
            expected,
            predicate: Some(PresencePredicate::Lacks),
        }
    }

    /// Matches when `field` is missing from the configuration object the router returned, or
    /// holds `expected`.
    #[inline]
    #[must_use]
    pub const fn absent_or(path: Vec<String>, field: String, expected: Value) -> Self {
        Self {
            row: None,
            key: Vec::new(),
            path,
            field,
            expected,
            predicate: Some(PresencePredicate::AbsentOr),
        }
    }

    /// Names the members that every row of a [`PresencePredicate::Lacks`] collection
    /// carries, such as a server's address; by default every member expected with a value.
    #[inline]
    #[must_use]
    pub fn keyed(mut self, key: Vec<String>) -> Self {
        self.key = key;
        self
    }

    /// Checks this expectation against the router as it is now, outside a change: the
    /// state a caller needs before it plans the change.
    ///
    /// # Errors
    /// [`WorkflowError::VerificationFailed`] when the expectation does not hold, and the
    /// read's [`WorkflowError`] when the router cannot be read.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, only reads router state.
    #[inline]
    pub async fn check(&self, client: &RciClient) -> Result<(), WorkflowError> {
        let baseline = Baseline::capture(client, slice::from_ref(self)).await?;
        verification::verify(client, self, &baseline)
            .await
            .map(drop)
    }

    /// Creates a read-back expectation.
    #[inline]
    #[must_use]
    pub const fn new(path: Vec<String>, field: String, expected: Value) -> Self {
        Self {
            row: None,
            key: Vec::new(),
            path,
            field,
            expected,
            predicate: None,
        }
    }

    /// Creates a secret-safe JSON pointer presence or byte-length expectation.
    #[inline]
    #[must_use]
    pub const fn presence(path: Vec<String>, field: String, predicate: PresencePredicate) -> Self {
        Self {
            row: None,
            key: Vec::new(),
            path,
            field,
            expected: Value::Null,
            predicate: Some(predicate),
        }
    }

    /// Expects the password of the router account `name` to differ from the one stored
    /// before the write ([`PresencePredicate::ConfigAccountPassword`]); a failure names the
    /// account's password line, never the password.
    #[inline]
    #[must_use]
    pub fn account_password(name: &str) -> Self {
        let mut spec = Self::replaced(format!("user {name} password"));
        spec.predicate = Some(PresencePredicate::ConfigAccountPassword);
        spec
    }

    /// Expects the running-configuration credential stored under the command words
    /// `prefix` (such as `user admin password`) to differ from the one stored before the
    /// write; a failure names `prefix`, never the credential.
    #[inline]
    #[must_use]
    pub fn replaced(prefix: String) -> Self {
        Self {
            row: None,
            key: Vec::new(),
            path: Vec::new(),
            expected: Value::String(prefix.clone()),
            field: prefix,
            predicate: Some(PresencePredicate::ConfigSecretReplaced),
        }
    }
}

/// How a [`ChangeRequest`] reaches its RCI resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub enum ChangeMethod {
    /// Sets the resource from the request body.
    Post,
    /// Deletes the resource; the body becomes the query parameters.
    Delete,
}

/// One validated mutation or deletion request.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct ChangeRequest {
    /// Whether the body is posted or the resource deleted.
    pub method: ChangeMethod,
    /// Space-separated catalog path.
    pub catalog_path: String,
    /// Slash-separated RCI resource path segments.
    pub rci_path: Vec<String>,
    /// Mutation body, or the deletion query parameters.
    pub body: SecretValue,
    /// Read-back expectations.
    pub verify: Vec<VerificationSpec>,
    /// Permission required to execute this operation.
    pub permission: Permission,
    /// Redacted audit parameters.
    pub audit_params: Value,
}

impl ChangeRequest {
    /// Creates a mutation request with read-back and redacted audit data.
    #[inline]
    #[must_use]
    pub fn new(
        catalog_path: String,
        rci_path: Vec<String>,
        body: Value,
        verify: Vec<VerificationSpec>,
        permission: Permission,
        mut audit_params: Value,
    ) -> Self {
        let protected_body = SecretValue::new(&catalog_path, body);
        protected_body.scrub(&mut audit_params);
        Self {
            method: ChangeMethod::Post,
            catalog_path,
            rci_path,
            body: protected_body,
            verify,
            permission,
            audit_params,
        }
    }

    /// Creates a deletion request whose `query` parameters are protected like a body.
    #[inline]
    #[must_use]
    pub fn delete(
        catalog_path: String,
        rci_path: Vec<String>,
        query: Value,
        verify: Vec<VerificationSpec>,
        permission: Permission,
        audit_params: Value,
    ) -> Self {
        let request = Self::new(
            catalog_path,
            rci_path,
            query,
            verify,
            permission,
            audit_params,
        );
        Self {
            method: ChangeMethod::Delete,
            ..request
        }
    }
}

/// One root RCI batch item; the workflow validates it from its value.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct BatchItem {
    /// Root RCI object sent to the router.
    pub value: SecretValue,
}

impl BatchItem {
    /// Protects one root RCI object.
    #[inline]
    #[must_use]
    pub fn new(value: Value) -> Self {
        Self {
            value: SecretValue::new("", value),
        }
    }
}

/// One protected root RCI batch mutation.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct BatchChangeRequest {
    /// Ordered catalog-validated root RCI items.
    pub items: Vec<BatchItem>,
    /// Read-back expectations after all items complete.
    pub verify: Vec<VerificationSpec>,
    /// Permission required to execute this operation.
    pub permission: Permission,
    /// Redacted audit parameters.
    pub audit_params: Value,
}

impl BatchChangeRequest {
    /// Creates a protected root RCI batch mutation.
    #[inline]
    #[must_use]
    pub fn new(
        items: Vec<BatchItem>,
        verify: Vec<VerificationSpec>,
        permission: Permission,
        mut audit_params: Value,
    ) -> Self {
        for item in &items {
            item.value.scrub(&mut audit_params);
        }
        Self {
            items,
            verify,
            permission,
            audit_params,
        }
    }
}

/// Root RCI batch result, including item-level refusals.
#[derive(Debug)]
#[non_exhaustive]
pub struct BatchChangeResult {
    /// Successful items containing changes, excluding read answers.
    pub applied_changes: usize,
    /// Successful change items containing management operations.
    pub applied_management_changes: usize,
    /// Successful ordinary writes remain unsaved until an explicit save.
    pub unsaved: bool,
    /// The batch's audit entry: written, or still queued.
    pub audit: AuditReceipt,
    /// Whether all successful items were persisted immediately, with at least one success.
    pub persists_immediately: bool,
    /// Persisted leaf paths from successful items only.
    pub persisted_paths: Vec<String>,
    /// Ordered per-item router responses, including item-level failures.
    pub responses: Vec<Result<RciResponse, RciError>>,
}

/// One protected CLI parser mutation.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[non_exhaustive]
pub struct CliChangeRequest {
    /// Ordered catalog-validated parser commands.
    pub commands: Vec<CliCommand>,
    /// Read-back expectations after all commands complete.
    pub verify: Vec<VerificationSpec>,
    /// Permission required to execute this operation.
    pub permission: Permission,
    /// Redacted audit parameters.
    pub audit_params: Value,
    /// The commands may end the router session (reboot, reset): the workflow neither reads
    /// back nor reads the router's state afterwards, and audits the outcome as unknown.
    pub terminal: bool,
}

impl CliChangeRequest {
    /// Creates a protected CLI parser mutation.
    #[inline]
    #[must_use]
    pub fn new(
        commands: Vec<CliCommand>,
        verify: Vec<VerificationSpec>,
        permission: Permission,
        mut audit_params: Value,
    ) -> Self {
        for command in &commands {
            command.secrets().scrub(&mut audit_params);
        }
        Self {
            commands,
            verify,
            permission,
            audit_params,
            terminal: false,
        }
    }

    /// Creates a protected terminal CLI parser mutation, which needs no reachable router
    /// once its commands are sent.
    #[inline]
    #[must_use]
    pub fn terminal(
        commands: Vec<CliCommand>,
        permission: Permission,
        audit_params: Value,
    ) -> Self {
        let request = Self::new(commands, Vec::new(), permission, audit_params);
        Self {
            terminal: true,
            ..request
        }
    }
}

/// Successful CLI parser mutation result.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CliChangeResult {
    /// Ordinary writes always remain unsaved until an explicit save.
    pub unsaved: bool,
    /// Ordered router responses for the parser commands.
    pub responses: Vec<RciBody>,
    /// The change's audit entry: written, or still queued.
    pub audit: AuditReceipt,
}

/// Successful terminal CLI parser mutation result.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct TerminalCliChangeResult {
    /// Ordered router responses received before the session became unreachable.
    pub responses: Vec<RciBody>,
    /// The change's audit entry: written, or still queued.
    pub audit: AuditReceipt,
}

impl From<CliChangeResult> for TerminalCliChangeResult {
    #[inline]
    fn from(result: CliChangeResult) -> Self {
        Self {
            responses: result.responses,
            audit: result.audit,
        }
    }
}

/// Successful mutation result.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ChangeResult {
    /// Ordinary writes always remain unsaved until an explicit save.
    pub unsaved: bool,
    /// The change's audit entry: written, or still queued.
    pub audit: AuditReceipt,
}

/// Change workflow failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "front ends import this type unqualified next to other crates' errors"
)]
pub enum WorkflowError {
    /// Secret CLI construction failed before dispatch.
    #[error(transparent)]
    SecretCommand(#[from] SecretCommandError),
    /// Router lease is held by another actor.
    #[error("router busy: {actor}")]
    RouterBusy {
        /// Actor shown to the user.
        actor: String,
    },
    /// Permission or router scope denied the action.
    #[error("permission denied for router {router}")]
    PermissionDenied {
        /// Router id.
        router: String,
    },
    /// Catalog validation rejected the request.
    #[error("catalog validation failed")]
    CatalogValidation {
        /// Actionable catalog issues.
        issues: Vec<ValidationIssue>,
    },
    /// Another agent changed the router.
    #[error("router configuration changed concurrently by {agent}")]
    Conflict {
        /// Last-changing agent.
        agent: String,
    },
    /// Read-back did not match one expected field.
    #[error("verification failed for {field}")]
    VerificationFailed {
        /// JSON pointer that did not match.
        field: String,
    },
    /// State storage failed.
    #[error(transparent)]
    State(#[from] StateError),
    /// Registry or client setup failed.
    #[error(transparent)]
    Registry(#[from] RegistryError),
    /// Router request failed.
    #[error(transparent)]
    Rci(#[from] RciError),
    /// Backup failed.
    #[error(transparent)]
    Backup(#[from] BackupError),
    /// Audit append failed.
    #[error(transparent)]
    Audit(#[from] AuditError),
    /// Router response had an unusable shape.
    #[error("router returned an invalid last-change response")]
    InvalidResponse,
    /// The router's firmware has no command catalog.
    #[error("router firmware has no command catalog")]
    UnsupportedFirmware,
    /// A configuration downloaded from the router could not be decoded.
    #[error("router configuration could not be decoded")]
    UndecodableConfig,
    /// The router answered with a body of an unexpected kind or shape.
    #[error("router returned an unexpected response body")]
    UnexpectedBody,
    /// The planning layer refused the change.
    #[error(transparent)]
    Refused(#[from] refusal::Refusal),
    /// Explicit save or commit did not settle before the deadline.
    #[error("router save timed out")]
    SaveTimeout,
    /// The router's recovery timer is already armed by somebody else; a safety bracket
    /// leaves it to its owner and sends nothing.
    #[error("the router's recovery timer is already armed")]
    RecoveryTimerInUse,
    /// An account was added, but the rest of its change failed. `removed` says whether the
    /// account this change added was removed again.
    #[error("the new account was not completed: {cause}")]
    AccountIncomplete {
        /// The added account.
        name: String,
        /// Whether it was removed again.
        removed: bool,
        /// Why the change failed.
        cause: Box<Self>,
    },
    /// The request that would make the change no longer has an owner; nothing was sent.
    #[error("the change has no owner any more")]
    Unowned,
}

/// Shared services and backup-window state for all change sets.
#[expect(
    clippy::module_name_repetitions,
    reason = "front ends import this type unqualified next to other crates' workflows"
)]
pub struct ChangeWorkflow {
    /// State store owning cross-process leases.
    state: StateStore,
    /// Router clients.
    registry: Arc<RouterRegistry>,
    /// Encrypted backups.
    backups: Arc<BackupStore>,
    /// Serialized audit appender.
    audit: AuditLog,
    /// Most recent automatic backup time per router.
    backup_times: Mutex<BTreeMap<String, SystemTime>>,
    /// In-process actor labels for better busy errors (held synchronously, never across await).
    lease_actors: SyncMutex<BTreeMap<String, String>>,
    /// The process's open safety brackets.
    brackets: Brackets,
}

impl fmt::Debug for ChangeWorkflow {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangeWorkflow")
            .field("state", &self.state)
            .field("registry", &self.registry)
            .field("backups", &self.backups)
            .field("audit", &self.audit)
            .field("brackets", &self.brackets)
            .finish_non_exhaustive()
    }
}

impl ChangeWorkflow {
    /// Creates a workflow service.
    #[inline]
    #[must_use]
    pub fn new(
        state: StateStore,
        registry: Arc<RouterRegistry>,
        backups: Arc<BackupStore>,
        audit: AuditLog,
    ) -> Arc<Self> {
        Arc::new(Self {
            state,
            registry,
            backups,
            audit,
            backup_times: Mutex::new(BTreeMap::new()),
            lease_actors: SyncMutex::new(BTreeMap::new()),
            brackets: Brackets::default(),
        })
    }

    /// Starts a leased change set after checking permission and scope; the router state
    /// it reads becomes the baseline that later writes are checked against.
    ///
    /// # Errors
    ///
    /// Returns busy, permission, registry, state, or last-change errors.
    // NOT cancel-safe: cancellation after lease acquisition releases it through Drop.
    #[inline]
    pub async fn begin(
        self: &Arc<Self>,
        router: &str,
        actor: Actor,
        role: &Role,
        force: bool,
    ) -> Result<ChangeSet, WorkflowError> {
        let reservation = self.reserve(router, &actor, role)?;
        self.begin_with_client(reservation, actor, role, force, None)
            .await
    }

    /// Takes `router`'s write lease for `actor` before its change set begins, so that a
    /// busy router is refused before any work is started for it; dropping the
    /// reservation releases the lease.
    ///
    /// # Errors
    ///
    /// Returns busy, permission, audit, or state errors.
    #[inline]
    pub fn reserve(
        self: &Arc<Self>,
        router: &str,
        actor: &Actor,
        role: &Role,
    ) -> Result<Reservation, WorkflowError> {
        self.audit_alive()?;
        authorize(role, Permission::Read, router).map_err(map_permission)?;
        let lease = match self.state.try_lease(router) {
            Ok(lease) => lease,
            Err(StateError::StateLocked { path: _ }) => {
                let actor_name = self
                    .lease_actors
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(router)
                    .cloned()
                    .unwrap_or_else(|| "another process".to_owned());
                return Err(WorkflowError::RouterBusy { actor: actor_name });
            }
            Err(error) => return Err(error.into()),
        };
        drop(
            self.lease_actors
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(router.to_owned(), actor.id.clone()),
        );
        Ok(Reservation {
            router: router.to_owned(),
            actor_label: LeaseActorGuard {
                workflow: Arc::clone(self),
                router: router.to_owned(),
            },
            lease,
        })
    }

    /// Starts a migration lease, permitting explicitly requested factory setup.
    ///
    /// # Errors
    /// Returns authorization, lease, authentication, or inventory failures.
    // NOT cancel-safe: cancellation releases the acquired lease.
    #[inline]
    pub async fn begin_migration(
        self: &Arc<Self>,
        router: &str,
        actor: Actor,
        role: &Role,
    ) -> Result<ChangeSet, WorkflowError> {
        let client = self.registry.bootstrap_client(role, router).await?;
        let reservation = self.reserve(router, &actor, role)?;
        self.begin_with_client(reservation, actor, role, false, Some(client))
            .await
    }

    /// Starts a migration change set on the lease `reservation` already holds.
    ///
    /// # Errors
    /// Returns authentication, inventory, or last-change failures.
    // NOT cancel-safe: cancellation releases the reserved lease.
    #[inline]
    pub async fn begin_reserved_migration(
        self: &Arc<Self>,
        reservation: Reservation,
        actor: Actor,
        role: &Role,
    ) -> Result<ChangeSet, WorkflowError> {
        let client = self
            .registry
            .bootstrap_client(role, &reservation.router)
            .await?;
        self.begin_with_client(reservation, actor, role, false, Some(client))
            .await
    }

    /// Begins a change set on a reserved lease using a caller-selected migration client
    /// when supplied.
    ///
    /// # Errors
    /// [`WorkflowError`] when the router cannot be read, its catalog is missing, or the set
    /// cannot start.
    // NOT cancel-safe: cancellation releases the reserved lease.
    async fn begin_with_client(
        self: &Arc<Self>,
        reservation: Reservation,
        actor: Actor,
        role: &Role,
        force: bool,
        selected: Option<Arc<RciClient>>,
    ) -> Result<ChangeSet, WorkflowError> {
        let Reservation {
            router,
            actor_label,
            lease,
        } = reservation;
        let migration = selected.is_some();
        let client = match selected {
            Some(client) => client,
            None => self.registry.client(&router).await?,
        };
        let baseline = read_last_change(&client).await?;
        let info = if migration {
            client.detect().await?
        } else {
            self.registry.poll_info(&router).await?
        };
        let catalog =
            Catalog::for_router(&info).map_err(|_error| WorkflowError::UnsupportedFirmware)?;
        Ok(ChangeSet {
            workflow: Arc::clone(self),
            router,
            actor,
            role: role.clone(),
            client,
            catalog,
            baseline: baseline.clone(),
            expected: baseline,
            system_mode: info.system_mode,
            backed_up: false,
            force,
            lease: Some(lease),
            actor_label: Some(actor_label),
            receipts: Receipts::default(),
            request_id: request_id::next("change"),
            password_unverified: false,
        })
    }

    /// The encrypted backup store this workflow writes its automatic backups to; a
    /// migration reads its stored backup sources from it.
    #[inline]
    #[must_use]
    pub const fn backups(&self) -> &Arc<BackupStore> {
        &self.backups
    }

    /// The state directory owner holding this workflow's leases; front ends keep their
    /// own per-router records beside them.
    #[inline]
    #[must_use]
    pub const fn state(&self) -> &StateStore {
        &self.state
    }

    /// Refuses work that cannot produce its required audit receipt.
    ///
    /// # Errors
    /// Returns a typed audit failure after the writer terminates.
    #[inline]
    pub fn audit_alive(&self) -> Result<(), WorkflowError> {
        self.audit.require_alive().map_err(Into::into)
    }

    /// The safety brackets open in this process, for a server that waits for them before it
    /// exits.
    #[inline]
    #[must_use]
    pub const fn brackets(&self) -> &Brackets {
        &self.brackets
    }
}

/// A router's write lease taken before the change set that uses it; dropping it releases
/// the lease.
#[non_exhaustive]
pub struct Reservation {
    /// Router id.
    router: String,
    /// Removes the actor label before the lease is released (fields drop in order).
    actor_label: LeaseActorGuard,
    /// Cross-process lease.
    lease: StateLock,
}

impl fmt::Debug for Reservation {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reservation")
            .field("router", &self.router)
            .finish_non_exhaustive()
    }
}

/// Guard that removes the actor label from `lease_actors` on drop.
struct LeaseActorGuard {
    /// Shared workflow reference.
    workflow: Arc<ChangeWorkflow>,
    /// Router id to remove from the lease map.
    router: String,
}

impl Drop for LeaseActorGuard {
    fn drop(&mut self) {
        drop(
            self.workflow
                .lease_actors
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.router),
        );
    }
}

/// One router's leased sequence of writes.
pub struct ChangeSet {
    /// Shared workflow services.
    workflow: Arc<ChangeWorkflow>,
    /// Router id.
    router: String,
    /// Audit actor.
    actor: Actor,
    /// Permission role.
    role: Role,
    /// Shared router client.
    client: Arc<RciClient>,
    /// Router-specific catalog.
    catalog: Catalog,
    /// Last-change state when the set began.
    baseline: LastChange,
    /// Last-change state expected after our own writes.
    expected: LastChange,
    /// System mode detected when the set began; `None` when the router does not report one.
    system_mode: Option<SystemMode>,
    /// Whether this set made its required backup.
    backed_up: bool,
    /// Whether optimistic conflicts are explicitly overridden.
    force: bool,
    /// Cross-process lease.
    lease: Option<StateLock>,
    /// Guard that removes the actor label from `lease_actors` on drop.
    actor_label: Option<LeaseActorGuard>,
    /// Audit entries still queued when their change returned.
    receipts: Receipts,
    /// Correlation id of every audit entry of this set.
    request_id: String,
    /// Whether an account password of this set was accepted but could not be read back.
    password_unverified: bool,
}

impl fmt::Debug for ChangeSet {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangeSet")
            .field("router", &self.router)
            .field("actor", &self.actor)
            .field("baseline", &self.baseline)
            .field("expected", &self.expected)
            .field("backed_up", &self.backed_up)
            .field("force", &self.force)
            .field("request_id", &self.request_id)
            .finish_non_exhaustive()
    }
}

impl Drop for ChangeSet {
    #[inline]
    fn drop(&mut self) {
        // Whatever this set wrote, the next saved-state question compares afresh.
        self.workflow.registry.saved_states().forget(&self.router);
        drop(self.actor_label.take());
        drop(self.lease.take());
    }
}

impl ChangeSet {
    /// Rejects any change since this lease's last successful write, including the same agent.
    ///
    /// # Errors
    /// Returns a conflict or read failure without transmitting a mutation.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, this operation only reads router state.
    #[inline]
    pub async fn ensure_unchanged(&self) -> Result<(), WorkflowError> {
        let current = read_last_change(&self.client).await?;
        if current.checksum != self.expected.checksum {
            return Err(WorkflowError::Conflict {
                agent: current.agent,
            });
        }
        Ok(())
    }

    /// Restores the original transport and credential after router-side rollback.
    ///
    /// # Errors
    /// Returns authorization, original-origin reachability, or credential persistence errors.
    // NOT cancel-safe: registry persistence follows a successful original-client probe.
    #[inline]
    pub async fn restore_connection(
        &mut self,
        original: Arc<RciClient>,
    ) -> Result<(), WorkflowError> {
        authorize(&self.role, Permission::Migrate, &self.router).map_err(map_permission)?;
        let expected = read_last_change(&original).await?;
        let password = self
            .workflow
            .registry
            .get(&self.router)?
            .profile
            .password_file
            .is_some();
        let credentials = original.credentials();
        self.workflow
            .registry
            .transition(
                &self.router,
                Arc::clone(&original),
                password.then_some(credentials),
            )
            .await?;
        self.client = original;
        self.expected = expected;
        Ok(())
    }

    /// Returns the current client while this change set retains the write lease.
    #[inline]
    #[must_use]
    pub fn client(&self) -> Arc<RciClient> {
        Arc::clone(&self.client)
    }

    /// Reconnects using a confirmed origin and optional replacement primary credential.
    ///
    /// # Errors
    /// Returns permission, authentication, registry persistence, or read-back errors.
    // NOT cancel-safe: the router credential may already have changed before this transition.
    #[inline]
    pub async fn reconnect(
        &mut self,
        url: RouterUrl,
        credentials: Option<Credentials>,
    ) -> Result<(), WorkflowError> {
        authorize(&self.role, Permission::Migrate, &self.router).map_err(map_permission)?;
        let client = Arc::new(self.client.retarget(url, credentials.clone()).await?);
        let expected = read_last_change(&client).await?;
        self.workflow
            .registry
            .transition(&self.router, Arc::clone(&client), credentials)
            .await?;
        self.client = client;
        self.expected = expected;
        Ok(())
    }

    /// Uploads startup configuration through the leased, backed-up destructive workflow.
    ///
    /// # Errors
    /// Returns permission, conflict, backup, upload, or audit failures.
    // NOT cancel-safe: a transmitted upload can replace startup configuration before cancellation.
    #[inline]
    pub async fn upload_startup(&mut self, bytes: &SecretBytes) -> Result<(), WorkflowError> {
        self.prepare(Permission::Destructive).await?;
        drop(self.client.upload_startup_config(bytes).await?);
        drop(
            self.audit_cli(
                &[],
                "router.raw_restore_upload",
                json!({}),
                "startup_replaced",
            )
            .await?,
        );
        Ok(())
    }

    /// Replays migration commands while retaining partial results after a later failure.
    ///
    /// # Errors
    ///
    /// Returns failures before dispatch; subsequent failures remain in the returned result.
    // NOT cancel-safe: a transmitted line may apply before cancellation.
    #[inline]
    pub async fn replay(
        &mut self,
        commands: &[CliCommand],
        policy: ReplayPolicy,
    ) -> Result<ReplayResult, WorkflowError> {
        replay::run(self, commands, policy).await
    }

    /// Applies one mutation or deletion after catalog validation, backup, conflict check,
    /// and read-back.
    ///
    /// # Errors
    ///
    /// Returns validation, conflict, backup, request, verification, or audit errors.
    // NOT cancel-safe: cancellation after transmission may leave an applied unaudited mutation.
    #[inline]
    pub async fn apply(&mut self, request: ChangeRequest) -> Result<ChangeResult, WorkflowError> {
        authorize(&self.role, request.permission, &self.router).map_err(map_permission)?;
        let wire = request.body.expose_for_send();
        let http_method = match request.method {
            ChangeMethod::Post => HttpMethod::Post,
            ChangeMethod::Delete => HttpMethod::Delete,
        };
        let validated = self
            .catalog
            .validate(&request.catalog_path, http_method, wire.expose_secret())
            .map_err(|issues| WorkflowError::CatalogValidation { issues })?;
        if request.method == ChangeMethod::Delete && validated.has_secrets() {
            return Err(RciError::Validation.into());
        }
        self.check_conflict().await?;
        self.ensure_backup().await?;
        let baseline = Baseline::capture(&self.client, &request.verify).await?;
        let path =
            RciPath::from_segments(&request.rci_path).map_err(|_error| RciError::Validation)?;
        let sent = match request.method {
            ChangeMethod::Post => self.client.post(&path, wire.expose_secret()).await,
            ChangeMethod::Delete => self.client.delete(&path, wire.expose_secret()).await,
        };
        let written = Written::new(&self.router, [&validated]);
        drop(sent.map_err(|error| {
            written.failed(WorkflowError::Rci(scrub_error(
                validated.protected_value(),
                error,
            )))
        })?);
        self.password_unverified |= written
            .verified(&self.client, &request.verify, &baseline)
            .await?;
        self.expected = read_last_change(&self.client).await?;
        let (action, outcome, unsaved) = match request.method {
            ChangeMethod::Post if validated.risk == Risk::Read => (
                "router.change",
                "success",
                !validated.ordinary_paths.is_empty(),
            ),
            ChangeMethod::Post => (
                "router.change",
                applied_outcome(validated.persists_immediately),
                !validated.ordinary_paths.is_empty(),
            ),
            ChangeMethod::Delete => (
                "router.change_delete",
                applied_outcome(validated.persists_immediately),
                true,
            ),
        };
        let timestamp = SystemClock.unix_seconds();
        let mut audit_params = request.audit_params;
        validated.protected_value().scrub(&mut audit_params);
        let event = AuditEvent::new(timestamp, self.actor.clone(), action.to_owned())
            .with_router(self.router.clone())
            .with_target(request.catalog_path)
            .with_params(audit_params)
            .with_result(outcome.to_owned(), self.request_id.clone());
        let audit = self.receipts.record(&self.workflow.audit, event).await?;
        Ok(ChangeResult { unsaved, audit })
    }

    /// Applies root RCI items under the normal write protections, each validated once from
    /// the value it sends.
    ///
    /// # Errors
    ///
    /// Returns permission, validation, conflict, backup, request, verification, or audit
    /// errors.
    // NOT cancel-safe: cancellation after transmission may leave applied unaudited mutations.
    #[inline]
    pub async fn apply_batch(
        &mut self,
        request: BatchChangeRequest,
    ) -> Result<BatchChangeResult, WorkflowError> {
        authorize(&self.role, request.permission, &self.router).map_err(map_permission)?;
        let wire = request
            .items
            .iter()
            .map(|item| item.value.expose_for_send())
            .collect::<Vec<_>>();
        let validated = wire
            .iter()
            .map(|value| {
                self.catalog
                    .validate("", HttpMethod::Post, value.expose_secret())
                    .map_err(|issues| WorkflowError::CatalogValidation { issues })
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.check_conflict().await?;
        self.ensure_backup().await?;
        let baseline = Baseline::capture(&self.client, &request.verify).await?;
        let values = wire
            .iter()
            .map(|value| value.expose_secret().clone())
            .collect();
        let mut responses = match self.client.batch(values).await {
            Ok(responses) => responses,
            Err(failure) => {
                let error = self.interrupted_batch(&request, &validated, failure).await;
                return Err(Written::new(&self.router, &validated).failed(error));
            }
        };
        for response in &mut responses {
            for item in &request.items {
                match response {
                    Ok(value) => scrub_response(&item.value, value),
                    Err(error) => scrub_error_mut(&item.value, error),
                }
            }
        }
        let written = Written::new(&self.router, &validated);
        for (item, response) in validated.iter().zip(&responses) {
            if let Err(error) = response {
                written.item_rci(item, error);
            }
        }
        self.password_unverified |= written
            .verified(&self.client, &request.verify, &baseline)
            .await?;
        self.expected = read_last_change(&self.client).await?;
        let timestamp = SystemClock.unix_seconds();
        let completion =
            batch::completion(validated.iter().zip(responses.iter().map(Result::is_ok)));
        let outcome = completion.outcome();
        let audit_params = if completion.failed == 0 {
            request.audit_params
        } else {
            completion.refusal_params()
        };
        let event = AuditEvent::new(
            timestamp,
            self.actor.clone(),
            "router.change_batch".to_owned(),
        )
        .with_router(self.router.clone())
        .with_target(batch::target(&validated))
        .with_params(audit_params)
        .with_result(outcome.to_owned(), self.request_id.clone());
        let audit = self.receipts.record(&self.workflow.audit, event).await?;
        Ok(BatchChangeResult {
            applied_changes: completion.applied_changes,
            applied_management_changes: completion.applied_management_changes,
            unsaved: completion.unsaved,
            audit,
            persists_immediately: completion.persists_immediately,
            persisted_paths: completion.persisted_paths,
            responses,
        })
    }

    /// Audits the chunks of a batch the router applied before a later chunk failed, and
    /// returns the scrubbed failure (or the audit failure, which wins).
    // NOT cancel-safe: the writer can append after cancellation.
    async fn interrupted_batch(
        &mut self,
        request: &BatchChangeRequest,
        validated: &[ValidatedRequest],
        failure: BatchError,
    ) -> WorkflowError {
        let BatchError {
            completed,
            mut error,
            ..
        } = failure;
        for item in &request.items {
            error = scrub_error(&item.value, error);
        }
        let Some((params, outcome)) = batch::interrupted(validated, &completed) else {
            return WorkflowError::Rci(error);
        };
        let event = AuditEvent::new(
            SystemClock.unix_seconds(),
            self.actor.clone(),
            "router.change_batch".to_owned(),
        )
        .with_router(self.router.clone())
        .with_target(batch::target(validated))
        .with_params(params)
        .with_result(outcome.to_owned(), self.request_id.clone());
        match self.receipts.record(&self.workflow.audit, event).await {
            Ok(_receipt) => WorkflowError::Rci(error),
            Err(audit) => WorkflowError::from(audit),
        }
    }

    /// Applies catalog-validated CLI parser commands under the normal write protections;
    /// a terminal request skips the read-back and the final state read.
    ///
    /// # Errors
    ///
    /// Returns permission, conflict, backup, request, verification, or audit errors. A
    /// line the router refuses is the error; when it accepted other lines first, their
    /// partial change is audited like a partly refused root batch.
    // NOT cancel-safe: cancellation after transmission may leave applied unaudited mutations.
    #[inline]
    pub async fn apply_cli(
        &mut self,
        request: CliChangeRequest,
    ) -> Result<CliChangeResult, WorkflowError> {
        for command in &request.commands {
            drop(command.expose_for_send()?);
        }
        self.prepare(request.permission).await?;
        self.send_cli(request, Refresh::Required).await
    }

    /// Sends a recovery-timer step (disarm, keep-alive, rollback) under the change's
    /// permission and router scope, but without the conflict check and the backup of a
    /// configuration change: a foreign change or a failed backup must never keep the timer
    /// from being stopped or resolved. A foreign change seen before the step stays a
    /// conflict for later writes.
    ///
    /// # Errors
    ///
    /// Returns a local refusal for anything but a recovery-timer request, or permission,
    /// request, verification, or audit errors.
    // NOT cancel-safe: cancellation after transmission may leave the step applied unaudited.
    #[inline]
    pub async fn apply_recovery(
        &mut self,
        request: CliChangeRequest,
    ) -> Result<CliChangeResult, WorkflowError> {
        recovery::run(self, request).await
    }

    /// Sends validated, authorized CLI commands, reads back, refreshes the expected state
    /// as `refresh` says, and audits the change.
    ///
    /// # Errors
    /// [`WorkflowError`] when the commands are refused, fail to send, fail their read-back,
    /// or cannot be audited.
    // NOT cancel-safe: cancellation after transmission may leave applied unaudited mutations.
    async fn send_cli(
        &mut self,
        request: CliChangeRequest,
        refresh: Refresh,
    ) -> Result<CliChangeResult, WorkflowError> {
        let baseline = if request.terminal {
            Baseline::default()
        } else {
            Baseline::capture(&self.client, &request.verify).await?
        };
        let written = Written::new(
            &self.router,
            request.commands.iter().map(CliCommand::validated),
        );
        let answers = self
            .dispatch_cli(&request.commands)
            .await
            .map_err(|error| written.failed(error))?;
        for (command, answer) in request.commands.iter().zip(&answers) {
            if let Err(error) = answer {
                written.item(command.validated(), error);
            }
        }
        let completion = batch::completion(
            request
                .commands
                .iter()
                .map(CliCommand::validated)
                .zip(answers.iter().map(Result::is_ok)),
        );
        let responses = match answers.into_iter().collect::<Result<Vec<_>, _>>() {
            Ok(responses) => responses,
            Err(refusal) => {
                if completion.succeeded != 0 {
                    let action = if request.terminal {
                        "router.change_cli_terminal"
                    } else {
                        "router.change_cli"
                    };
                    let (params, outcome) = (completion.refusal_params(), completion.outcome());
                    drop(
                        self.audit_cli(&request.commands, action, params, outcome)
                            .await?,
                    );
                }
                return Err(refusal);
            }
        };
        let unsaved = request
            .commands
            .iter()
            .any(|command| !command.validated().ordinary_paths.is_empty());
        let persists_immediately = !unsaved
            && request
                .commands
                .iter()
                .any(|command| !command.validated().persisted_paths.is_empty());
        let (action, outcome) = if request.terminal {
            ("router.change_cli_terminal", "applied_state_unknown")
        } else {
            self.password_unverified |= written
                .verified(&self.client, &request.verify, &baseline)
                .await?;
            match refresh {
                Refresh::Required => self.expected = read_last_change(&self.client).await?,
                Refresh::Optional => {
                    if let Ok(current) = read_last_change(&self.client).await {
                        self.expected = current;
                    }
                }
                Refresh::Keep => {}
            }
            (
                "router.change_cli",
                if !unsaved && !persists_immediately {
                    "success"
                } else {
                    applied_outcome(persists_immediately)
                },
            )
        };
        let audit = self
            .audit_cli(&request.commands, action, request.audit_params, outcome)
            .await?;
        Ok(CliChangeResult {
            unsaved,
            responses,
            audit,
        })
    }

    /// Explicitly saves running configuration and waits until startup no longer differs.
    ///
    /// # Errors
    ///
    /// Returns permission, conflict, request, decode, audit, or timeout errors.
    // NOT cancel-safe: cancellation after the save command may leave configuration persisted.
    #[inline]
    pub async fn save(&mut self) -> Result<(), WorkflowError> {
        authorize(&self.role, Permission::Save, &self.router).map_err(map_permission)?;
        self.check_conflict().await?;
        drop(self.client.parse("system configuration save").await?);
        self.wait_saved("router.save").await
    }

    /// Explicitly commits a fail-safe change and waits until startup no longer differs.
    ///
    /// # Errors
    ///
    /// Returns permission, conflict, request, decode, audit, or timeout errors.
    // NOT cancel-safe: cancellation after the commit command may leave configuration persisted.
    #[inline]
    pub async fn commit(&mut self) -> Result<(), WorkflowError> {
        authorize(&self.role, Permission::Save, &self.router).map_err(map_permission)?;
        self.check_conflict().await?;
        drop(
            self.client
                .parse("system configuration fail-safe commit")
                .await?,
        );
        self.wait_saved("router.commit").await
    }

    /// Refuses work that cannot produce its required audit receipt.
    ///
    /// # Errors
    /// Returns a typed audit failure after the writer terminates.
    #[inline]
    pub fn audit_alive(&self) -> Result<(), WorkflowError> {
        self.workflow.audit_alive()
    }

    /// Whether the router accepted an account password of this set that could not be read
    /// back, because it reports no account password.
    #[inline]
    #[must_use]
    pub const fn password_unverified(&self) -> bool {
        self.password_unverified
    }

    /// Records the set's audit entries under the caller's correlation `request_id` instead
    /// of the one the set drew when it began; the caller keeps it unique per request.
    #[inline]
    #[must_use]
    pub fn with_request_id(mut self, request_id: String) -> Self {
        self.request_id = request_id;
        self
    }

    /// Makes later changes of this set return without waiting for their audit entries,
    /// until [`Self::settle_audit`]; the entries are still written in the order sent.
    #[inline]
    pub const fn defer_audit(&mut self) {
        self.receipts.defer();
    }

    /// Stops deferring and waits at most `limit` for the entries still queued.
    ///
    /// # Errors
    /// Returns the writer's failure when it stopped before writing one of them; entries
    /// still queued at the deadline stay queued and are no error.
    // cancel-safe: waiting only observes the audit writer's progress.
    #[inline]
    pub async fn settle_audit(&mut self, limit: Duration) -> Result<(), WorkflowError> {
        Ok(self.receipts.settle(limit).await?)
    }

    /// Whether an audit entry of this set is still queued, to be written once the append
    /// lock is free.
    #[inline]
    #[must_use]
    pub fn audit_pending(&self) -> bool {
        self.receipts.any_pending()
    }

    /// The handles of this set's audit entries that were still queued when their change
    /// returned; each tells later whether its entry was written meanwhile.
    #[inline]
    #[must_use]
    pub fn queued_audit(&self) -> Vec<Pending> {
        self.receipts.queued()
    }

    /// Counts a safety bracket of this change set as open until the guard is dropped.
    #[inline]
    pub fn enter_bracket(&self) -> BracketGuard {
        self.workflow.brackets.enter()
    }

    /// Returns the baseline state captured when this change set began.
    #[inline]
    #[must_use]
    pub const fn baseline(&self) -> &LastChange {
        &self.baseline
    }

    /// Returns the system mode detected when this change set began.
    #[inline]
    #[must_use]
    pub const fn system_mode(&self) -> Option<&SystemMode> {
        self.system_mode.as_ref()
    }

    /// Whether the router runs changes not saved to startup, compared now.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, reads only.
    #[inline]
    pub async fn saved_state(&self) -> SavedState {
        saved_state::read(&self.client).await
    }

    /// Reads the current router last-change state while retaining the lease.
    ///
    /// # Errors
    ///
    /// Returns router request or response-shape errors.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, the router operation is a read.
    #[inline]
    pub async fn current_last_change(&self) -> Result<LastChange, WorkflowError> {
        read_last_change(&self.client).await
    }

    /// Takes the router's state as it is now as the one later writes of this set are checked
    /// against.
    ///
    /// A caller whose own change failed after part of it had been applied uses it before the
    /// lines that undo that change: the part applied moved the state the conflict check
    /// compares, and the undoing would be refused as foreign. It takes any foreign change
    /// made since too, so what proves the undoing is the caller's own is read after it.
    ///
    /// # Errors
    ///
    /// Returns router request or response-shape errors.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, the router operation is a read.
    #[inline]
    pub async fn adopt_current_state(&mut self) -> Result<(), WorkflowError> {
        self.expected = read_last_change(&self.client).await?;
        Ok(())
    }

    /// Runs a write's preflight without sending a change: authorization of `permission`
    /// and the router scope, the conflict check, and the automatic backup. A caller that
    /// must know whether a refused step sent anything runs it first.
    ///
    /// # Errors
    ///
    /// Returns permission, conflict, router request, backup, or state errors.
    // NOT cancel-safe: cancellation can interrupt backup preparation.
    #[inline]
    pub async fn prepare(&mut self, permission: Permission) -> Result<(), WorkflowError> {
        authorize(&self.role, permission, &self.router).map_err(map_permission)?;
        self.check_conflict().await?;
        self.ensure_backup().await
    }

    /// Sends CLI commands and returns each line's answer in order; a failed request is the
    /// error.
    ///
    /// # Errors
    /// [`WorkflowError`] when a command cannot be exposed, a single command fails, or an
    /// answer has an unexpected kind; a failed batch line is its entry in the answers.
    // NOT cancel-safe: dispatched commands may apply before cancellation.
    async fn dispatch_cli(
        &self,
        commands: &[CliCommand],
    ) -> Result<Vec<Result<RciBody, WorkflowError>>, WorkflowError> {
        let lines = commands
            .iter()
            .map(CliCommand::expose_for_send)
            .collect::<Result<Vec<_>, _>>()?;
        let scrub_failure = |mut error| {
            for command in commands {
                error = scrub_error(command.secrets(), error);
            }
            WorkflowError::Rci(error)
        };
        let mut answers = match lines.as_slice() {
            [] => Vec::new(),
            [line] => vec![Ok(self.client.parse(line).await.map_err(scrub_failure)?)],
            many => {
                // A failed chunk becomes the answer of its first line, after the lines the
                // router already answered, so a partial change is audited like a refusal.
                let (answered, failure) = match self
                    .client
                    .parse_batch(many.iter().map(|line| line.as_str()))
                    .await
                {
                    Ok(answered) => (answered, None),
                    Err(BatchError {
                        completed, error, ..
                    }) => (completed, Some(error)),
                };
                answered
                    .into_iter()
                    .map(|response| response.map(RciBody::Json).map_err(scrub_failure))
                    .chain(failure.map(|error| Err(scrub_failure(error))))
                    .collect()
            }
        };
        for response in answers.iter_mut().filter_map(|answer| answer.as_mut().ok()) {
            for command in commands {
                match response {
                    RciBody::Json(value) => scrub_response(command.secrets(), value),
                    RciBody::Text(text) => *text = command.secrets().scrub_text(text),
                    _ => return Err(WorkflowError::UnexpectedBody),
                }
            }
        }
        Ok(answers)
    }

    /// Records a CLI mutation audit event without contacting the router.
    ///
    /// # Errors
    /// [`WorkflowError::Audit`] when the event cannot be queued or its write does not
    /// settle.
    // NOT cancel-safe: the writer can append after cancellation.
    async fn audit_cli(
        &mut self,
        commands: &[CliCommand],
        action: &str,
        mut audit_params: Value,
        outcome: &str,
    ) -> Result<AuditReceipt, WorkflowError> {
        let timestamp = SystemClock.unix_seconds();
        for command in commands {
            command.secrets().scrub(&mut audit_params);
        }
        let target = commands
            .iter()
            .map(|command| command.validated().path.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let event = AuditEvent::new(timestamp, self.actor.clone(), action.to_owned())
            .with_router(self.router.clone())
            .with_target(target)
            .with_params(audit_params)
            .with_result(outcome.to_owned(), self.request_id.clone());
        Ok(self.receipts.record(&self.workflow.audit, event).await?)
    }

    /// Refuses any change since the last state observed after this set's own work, by
    /// any agent: every RCI client, kcc's own included, reports the same agent.
    ///
    /// # Errors
    /// [`WorkflowError::Conflict`] after a change by any agent, or the read failure.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, only reads router state.
    async fn check_conflict(&self) -> Result<(), WorkflowError> {
        if self.force {
            return Ok(());
        }
        let current = read_last_change(&self.client).await?;
        if current.checksum != self.expected.checksum {
            return Err(WorkflowError::Conflict {
                agent: current.agent,
            });
        }
        Ok(())
    }

    /// Makes at most one automatic backup per router in the rolling window; the backup is
    /// written on the blocking pool.
    ///
    /// # Errors
    /// [`WorkflowError`] when the startup configuration cannot be read or decoded, or the
    /// backup cannot be written.
    // NOT cancel-safe: cancellation can interrupt backup preparation; dropped while the
    // backup is written, the write still completes but the window is not marked.
    async fn ensure_backup(&mut self) -> Result<(), WorkflowError> {
        if self.backed_up {
            return Ok(());
        }
        let now = SystemTime::now();
        let needs_backup = self
            .workflow
            .backup_times
            .lock()
            .await
            .get(&self.router)
            .is_none_or(|last| {
                now.duration_since(*last)
                    .is_ok_and(|age| age >= BACKUP_WINDOW)
            });
        if needs_backup {
            let bytes = self.client.download_config(ConfigKind::Startup).await?;
            let text = str::from_utf8(bytes.expose_secret())
                .map_err(|_error| WorkflowError::UndecodableConfig)?;
            let secret = SecretString::from(text.to_owned());
            let backups = Arc::clone(&self.workflow.backups);
            let router = self.router.clone();
            drop(
                blocking::run(self.workflow.state.dir(), move || {
                    backups.create(&router, "pre-change", &secret)
                })
                .await
                .map_err(WorkflowError::Backup)?,
            );
            let _previous = self
                .workflow
                .backup_times
                .lock()
                .await
                .insert(self.router.clone(), now);
        }
        self.backed_up = true;
        Ok(())
    }

    /// Polls until save completion and appends the explicit persistence audit event.
    ///
    /// # Errors
    /// [`WorkflowError::SaveTimeout`] when the save does not settle in time; otherwise a
    /// read or audit failure.
    // NOT cancel-safe: the save may complete before the audit append.
    async fn wait_saved(&mut self, action: &str) -> Result<(), WorkflowError> {
        let deadline = Instant::now()
            .checked_add(SAVE_TIMEOUT)
            .ok_or(WorkflowError::SaveTimeout)?;
        loop {
            // An unreadable configuration proves nothing either way: the router accepted
            // the command, and every surface reports the state as unknown.
            if saved_state::read(&self.client).await != SavedState::Unsaved {
                self.workflow.registry.saved_states().forget(&self.router);
                self.expected = read_last_change(&self.client).await?;
                let event = AuditEvent::new(
                    SystemClock.unix_seconds(),
                    self.actor.clone(),
                    action.to_owned(),
                )
                .with_router(self.router.clone())
                .with_result("saved".to_owned(), self.request_id.clone());
                drop(self.receipts.record(&self.workflow.audit, event).await?);
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(WorkflowError::SaveTimeout);
            }
            sleep(Duration::from_millis(250)).await;
        }
    }
}

/// Reads and decodes `show last-change`.
///
/// # Errors
/// [`WorkflowError`] when the read fails or its answer cannot be decoded.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned router
// session. Apart from that, only reads router state.
async fn read_last_change(client: &RciClient) -> Result<LastChange, WorkflowError> {
    let path = RciPath::from_segments(["show", "last-change"])
        .map_err(|_error| WorkflowError::InvalidResponse)?;
    let RciBody::Json(response) = client.show(&path, &()).await? else {
        return Err(WorkflowError::UnexpectedBody);
    };
    let value = response.value;
    Ok(LastChange {
        checksum: value
            .get("checksum")
            .and_then(Value::as_str)
            .ok_or(WorkflowError::InvalidResponse)?
            .to_owned(),
        agent: value
            .get("agent")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        user: value
            .get("user")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        fail_safe: value.get("fail-safe").cloned().unwrap_or_else(|| json!({})),
    })
}

/// Scrubs router-controlled retained error detail before crossing the workflow boundary.
fn scrub_error(secrets: &SecretValue, mut error: RciError) -> RciError {
    scrub_error_mut(secrets, &mut error);
    error
}

/// Mutates only the router-provided text fields of an RCI error.
fn scrub_error_mut(secrets: &SecretValue, error: &mut RciError) {
    if let RciError::Rci {
        pointer: _,
        code,
        ident,
        message,
    } = error
    {
        *code = secrets.scrub_text(code);
        *ident = secrets.scrub_text(ident);
        *message = secrets.scrub_text(message);
    }
}

/// Scrubs both decoded JSON and the independently retained status projections.
fn scrub_response(secrets: &SecretValue, response: &mut RciResponse) {
    secrets.scrub(&mut response.value);
    for (_pointer, status) in response.statuses.iter_mut().chain(&mut response.warnings) {
        status.code = secrets.scrub_text(&status.code);
        status.ident = secrets.scrub_text(&status.ident);
        status.message = secrets.scrub_text(&status.message);
    }
}

/// Maps registry authorization failures into workflow errors.
fn map_permission(error: RegistryError) -> WorkflowError {
    match error {
        RegistryError::PermissionDenied { router } => WorkflowError::PermissionDenied { router },
        other @ (RegistryError::State(_)
        | RegistryError::InvalidProfile { reason: _ }
        | RegistryError::AlreadyExists { id: _ }
        | RegistryError::NotFound { id: _ }
        | RegistryError::ConfigDefined { id: _ }
        | RegistryError::ConfigRoute { id: _, url: _ }
        | RegistryError::CredentialFile { path: _, source: _ }
        | RegistryError::CredentialPermissions { path: _ }
        | RegistryError::Credential(_)
        | RegistryError::Rci(_)
        | RegistryError::ProfileLock
        | RegistryError::CredentialRead) => WorkflowError::Registry(other),
    }
}

/// Names whether a successful raw change remains unsaved or was persisted by the router.
const fn applied_outcome(persists_immediately: bool) -> &'static str {
    if persists_immediately {
        "applied_persisted"
    } else {
        "applied_unsaved"
    }
}
