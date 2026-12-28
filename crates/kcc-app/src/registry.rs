//! Router profile registry and shared authenticated client pool.

extern crate alloc;

mod auth;
mod budgets;
pub mod label;
#[cfg(test)]
mod local_socket_tests;
mod read_pool;
pub(crate) mod rules;
pub mod sealed_edit;
mod stored;
#[cfg(test)]
mod transition_tests;

use alloc::{collections::BTreeMap, sync::Arc};
#[cfg(unix)]
use core::net::SocketAddr;
use core::{fmt, str::FromStr as _};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{PoisonError, RwLock},
};

use kcc_rci::{
    AllowedNetwork, OutboundPolicy, RciClient, RciClientOptions, RciError, RouterUrl, TlsMode,
    auth::Credentials, auth_options::Options as RciAuthOptions, capabilities::RouterInfo,
    observe::RciObserver,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Mutex, OnceCell, watch},
    task::spawn_blocking,
};
use url::Url;

use crate::{
    blocking,
    credentials::{CredentialError, CredentialKind, CredentialStore},
    permissions::{Permission, Role},
    persist::{Migration, StateDoc, StateError, StateStore},
    saved_state::SavedStates,
    settings::{Config, OutboundConfig, RouterAuth, RouterProfile, RouterTls},
};

/// A state-backed router profile with optional read-only polling credentials.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ManagedRouterProfile {
    /// Stable slug id (`[a-z0-9-]{1,32}`).
    pub id: String,
    /// Display name people read ([`label::parse`] form); unset means the id. A stored
    /// label makes the state file unreadable by kcc 1.0.0, so none is written when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Router base URL.
    pub url: Url,
    /// Primary management login; may be empty for a token profile.
    pub login: String,
    /// File holding the primary password; unset for a token profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<PathBuf>,
    /// Authentication scheme.
    #[serde(default, skip_serializing_if = "RouterAuth::is_auto")]
    pub auth: RouterAuth,
    /// File holding the API token, with `auth = Token` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    /// Optional read-only polling login.
    pub read_login: Option<String>,
    /// Optional file holding the read-only polling password.
    pub read_password_file: Option<PathBuf>,
    /// TLS policy.
    pub tls: RouterTls,
    /// Whether live tests may use this router.
    pub test_device: bool,
    /// Free-form labels.
    pub tags: Vec<String>,
}

impl ManagedRouterProfile {
    /// Creates a password-authenticated profile with optional fields unset.
    #[inline]
    #[must_use]
    pub const fn new(id: String, url: Url, login: String, password_file: PathBuf) -> Self {
        Self {
            id,
            label: None,
            url,
            login,
            password_file: Some(password_file),
            auth: RouterAuth::Auto,
            token_file: None,
            read_login: None,
            read_password_file: None,
            tls: RouterTls::Verify,
            test_device: false,
            tags: Vec::new(),
        }
    }

    /// Validates the profile at the registry boundary.
    ///
    /// # Errors
    ///
    /// Returns [`RegistryError::InvalidProfile`] naming the first broken rule: id, URL,
    /// credential source, login, read-only pair or TLS pin. `kcc.toml` profiles follow the
    /// same rules.
    #[inline]
    pub fn validate(&self) -> Result<(), RegistryError> {
        rules::check(self).map_err(|fault| RegistryError::InvalidProfile {
            reason: fault.reason().to_owned(),
        })
    }

    /// The file holding this profile's credential of `kind`, when it has one.
    #[must_use]
    #[inline]
    pub fn credential_path(&self, kind: CredentialKind) -> Option<&Path> {
        match kind {
            CredentialKind::Password => self.password_file.as_deref(),
            CredentialKind::Token => self.token_file.as_deref(),
            CredentialKind::ReadPassword => self.read_password_file.as_deref(),
        }
    }

    /// The name people read: the label, or the id without one.
    #[must_use]
    #[inline]
    pub fn display_name(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.id)
    }

    /// Whether this profile reaches a different endpoint than `before`: another URL,
    /// login or TLS pin. Such a change needs the primary credential again and drops the
    /// read-only credential unless it is given again.
    #[must_use]
    #[inline]
    pub fn moves_endpoint(&self, before: &Self) -> bool {
        self.url != before.url || self.login != before.login || self.tls != before.tls
    }
}

/// Persisted state-defined router profiles.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct RoutersDocument {
    /// State-defined profiles.
    pub routers: Vec<ManagedRouterProfile>,
}

impl StateDoc for RoutersDocument {
    const FILE_NAME: &'static str = "routers.json";
    const SCHEMA: u32 = 1;
    const MIGRATIONS: &'static [Migration] = &[];
}

/// Where a merged profile was defined.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProfileSource {
    /// Read-only `kcc.toml` profile.
    Config,
    /// Mutable state profile.
    State,
}

/// One merged registry entry.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "front ends import this type unqualified next to other crates' entries"
)]
pub struct RegistryEntry {
    /// Profile data.
    pub profile: ManagedRouterProfile,
    /// Definition source.
    pub source: ProfileSource,
}

/// Registry failures.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "front ends import this type unqualified next to other crates' errors"
)]
pub enum RegistryError {
    /// State storage failed.
    #[error(transparent)]
    State(#[from] StateError),
    /// The caller lacks the required permission or router scope.
    #[error("permission denied for router {router}")]
    PermissionDenied {
        /// Router id.
        router: String,
    },
    /// A profile is malformed.
    #[error("invalid router profile: {reason}")]
    InvalidProfile {
        /// Validation reason.
        reason: String,
    },
    /// A profile id is already occupied.
    #[error("router profile {id} already exists")]
    AlreadyExists {
        /// Profile id.
        id: String,
    },
    /// A profile does not exist.
    #[error("router profile {id} was not found")]
    NotFound {
        /// Profile id.
        id: String,
    },
    /// Config-defined profiles are immutable through the registry.
    #[error("router profile {id} is config-defined and read-only")]
    ConfigDefined {
        /// Profile id.
        id: String,
    },
    /// A config-defined profile cannot move to another URL at run time: its URL lives in
    /// `kcc.toml`, so a reload would bring the old one back.
    #[error("router profile {id} is defined in kcc.toml: set its url to {url} there and reload")]
    #[non_exhaustive]
    ConfigRoute {
        /// Profile id.
        id: String,
        /// The URL the router now answers on.
        url: Url,
    },
    /// A credential file could not be read.
    #[error("cannot read router credential file {path}: {source}")]
    CredentialFile {
        /// Credential path.
        path: PathBuf,
        /// Underlying I/O error.
        source: io::Error,
    },
    /// Group or others can read a router credential file (unix only).
    #[error("router credential file {path} can be read by other users (chmod 600)")]
    CredentialPermissions {
        /// Credential path.
        path: PathBuf,
    },
    /// A kcc-managed encrypted credential could not be opened.
    #[error(transparent)]
    Credential(#[from] CredentialError),
    /// RCI connection or authentication failed.
    #[error(transparent)]
    Rci(#[from] RciError),
    /// The in-memory profile set is unavailable after a task panicked while updating it.
    #[error("router profile registry lock is poisoned")]
    ProfileLock,
    /// The task reading a router's credentials ended without an answer.
    #[error("router credential read did not complete")]
    CredentialRead,
}

/// Merged router registry and lazy one-client-per-profile pool.
#[expect(
    clippy::module_name_repetitions,
    reason = "front ends import this type unqualified next to other crates' registries"
)]
pub struct RouterRegistry {
    /// State store.
    store: StateStore,
    /// Reloadable config-defined profiles.
    config: RwLock<BTreeMap<String, ManagedRouterProfile>>,
    /// Effective profiles observed at the last local mutation or reload.
    profiles: RwLock<BTreeMap<String, ManagedRouterProfile>>,
    /// Outbound destination policy.
    outbound: OutboundPolicy,
    /// Most Argon2 iterations a router may ask for at ndw4 sign-in.
    argon2_max_iterations: u32,
    /// Lazy shared clients, one slot per router id; a slot is built outside the map lock.
    clients: Mutex<BTreeMap<String, ClientSlot>>,
    /// Shared read-only polling clients, invalidated with `clients`.
    read_clients: read_pool::ReadPool,
    /// Whether each router runs unsaved changes, as last compared.
    saved_states: SavedStates,
    /// Router budgets retained across client cache invalidation.
    budgets: budgets::Budgets,
    /// Per-router request and login observers (self-metrics).
    observers: Option<RciObserverFactory>,
    /// Encrypted credentials managed below the state root.
    credentials: Option<Arc<CredentialStore>>,
    /// Generation counter bumped after every change of the profile set.
    changes: watch::Sender<u64>,
}

/// The lazily built shared client of one router id.
type ClientSlot = Arc<OnceCell<Arc<RciClient>>>;

/// Builds the request and login observer of one router id (self-metrics).
pub type RciObserverFactory = Arc<dyn Fn(&str) -> Arc<dyn RciObserver> + Send + Sync>;

impl fmt::Debug for RouterRegistry {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let config_ids = self.config.read().map_or_else(
            |_error| Vec::new(),
            |config| config.keys().cloned().collect(),
        );
        f.debug_struct("RouterRegistry")
            .field("store", &self.store)
            .field("config_ids", &config_ids)
            .finish_non_exhaustive()
    }
}

impl RouterRegistry {
    /// Opens an opt-in factory-setup client without changing the registered profile.
    ///
    /// # Errors
    /// Returns permission, profile, credential, or connection errors.
    // cancel-safe: opens a client without writing router or registry state.
    #[inline]
    pub async fn bootstrap_client(
        &self,
        role: &Role,
        id: &str,
    ) -> Result<Arc<RciClient>, RegistryError> {
        authorize(role, Permission::Migrate, id)?;
        let profile = self.get(id)?.profile;
        let mut options = RciClientOptions::default().with_log_id(profile.id.clone());
        options.outbound = self.outbound.clone();
        options.tls = tls_mode(&profile.tls)?;
        options.budget = Some(self.budgets.get(id).await);
        options.auth = auth::options(
            self.credentials.as_deref(),
            &profile,
            CredentialUse::Primary,
        )?;
        options.auth.max_argon2_iterations = self.argon2_max_iterations;
        Ok(Arc::new(
            RciClient::connect_bootstrap_with(
                router_url(&profile)?,
                self.credentials(&profile, CredentialUse::Primary)?,
                options,
            )
            .await?,
        ))
    }

    /// Publishes a freshly authenticated client and replaces its primary password atomically.
    /// Only a leased workflow may call this transition.
    ///
    /// A Web UI or CLI profile gets the new password sealed and points at its sealed
    /// record; a `kcc.toml` profile (or any profile without a credential store) gets its
    /// own `password_file` rewritten. A token profile stores no password and keeps no
    /// cached client, so its next client signs in with the stored token.
    ///
    /// A `kcc.toml` profile keeps its URL: a client on another URL is refused before
    /// anything is written, because only an edit of `kcc.toml` can move that profile.
    ///
    /// The password and `routers.json` are written on the blocking pool while the client
    /// cache stays locked, so no client of the router is built in between.
    ///
    /// # Errors
    /// [`RegistryError::ConfigRoute`] for a `kcc.toml` profile and a client on another URL;
    /// [`RegistryError::NotFound`] for an unknown id; otherwise the credential or state
    /// write failure.
    // NOT cancel-safe: dropped while the password and profile are written, both writes still
    // complete on the blocking pool, but the loaded profile and the cached client stay the old
    // ones until the next reload.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the client cache stays locked across the writes so no client is built from a half-written profile"
    )]
    pub(crate) async fn transition(
        &self,
        id: &str,
        client: Arc<RciClient>,
        replacement: Option<Credentials>,
    ) -> Result<(), RegistryError> {
        let endpoint =
            Url::parse(client.router_url().as_str()).map_err(|_error| RciError::Validation)?;
        let mut clients = self.clients.lock().await;
        let source = if self.config.read().map_err(lock_error)?.contains_key(id) {
            ProfileSource::Config
        } else {
            ProfileSource::State
        };
        let mut profile = self
            .profiles
            .read()
            .map_err(lock_error)?
            .get(id)
            .cloned()
            .ok_or_else(|| RegistryError::NotFound { id: id.to_owned() })?;
        if matches!(source, ProfileSource::Config) && profile.url != endpoint {
            tracing::warn!(router = id, url = %endpoint, "kcc.toml router moved; edit its url");
            return Err(RegistryError::ConfigRoute {
                id: id.to_owned(),
                url: endpoint,
            });
        }
        let (credentials, store) = (self.credentials.clone(), self.store.clone());
        let written = blocking::run(self.store.dir(), move || {
            if let Some(credential) = &replacement {
                stored::replace_password(credentials.as_deref(), source, &mut profile, credential)?;
            }
            profile.url = endpoint;
            store.update::<RoutersDocument, _, _>(|document| {
                if let Some(stored) = document
                    .routers
                    .iter_mut()
                    .find(|entry| entry.id == profile.id)
                {
                    stored.clone_from(&profile);
                }
            })?;
            Ok::<_, RegistryError>(profile)
        })
        .await?;
        let token = written.password_file.is_none();
        drop(
            self.profiles
                .write()
                .map_err(lock_error)?
                .insert(id.to_owned(), written),
        );
        self.read_clients.forget(id);
        if token {
            drop(clients.remove(id));
        } else {
            drop(clients.insert(id.to_owned(), Arc::new(OnceCell::from(client))));
        }
        Ok(())
    }

    /// Builds a registry from immutable config profiles and mutable state profiles.
    ///
    /// # Errors
    ///
    /// Returns a profile or outbound-policy validation error.
    #[inline]
    pub fn new(
        store: StateStore,
        profiles: &[RouterProfile],
        outbound: &OutboundConfig,
    ) -> Result<Self, RegistryError> {
        let config = config_profiles(profiles)?;
        let state_profiles = read_state_profiles(&store)?;
        let effective = merged_profiles(&config, &state_profiles);
        let networks = outbound
            .allowed_networks
            .iter()
            .map(|network| AllowedNetwork::new(network.addr(), network.prefix_len()))
            .collect::<Result<Vec<_>, _>>()?;
        let policy = OutboundPolicy::default()
            .with_allowed_networks(networks)
            .with_allowed_suffixes(outbound.allowed_suffixes.clone())
            .with_loopback(outbound.allow_loopback);
        Ok(Self {
            store,
            config: RwLock::new(config),
            profiles: RwLock::new(effective),
            outbound: policy,
            argon2_max_iterations: outbound.argon2_max_iterations,
            clients: Mutex::new(BTreeMap::new()),
            read_clients: read_pool::ReadPool::default(),
            saved_states: SavedStates::default(),
            budgets: budgets::Budgets::default(),
            observers: None,
            credentials: None,
            changes: watch::Sender::new(0),
        })
    }

    /// Attaches the encrypted credential store used by kcc-managed profiles.
    #[must_use]
    #[inline]
    pub fn with_credentials(mut self, credentials: Arc<CredentialStore>) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Dials `address` over the Unix socket at `path` instead of TCP, for every client and
    /// check this registry builds (`kcc_rci::OutboundPolicy::with_local_socket`). The
    /// outbound policy still admits or refuses the address first.
    ///
    /// This hook exists only for tests that serve a fake router on a Unix socket; no
    /// configuration key, environment variable or Cargo feature reaches it.
    #[cfg(unix)]
    #[doc(hidden)]
    #[must_use]
    #[inline]
    pub fn with_local_socket<P>(mut self, address: SocketAddr, path: P) -> Self
    where
        P: Into<PathBuf>,
    {
        self.outbound = self.outbound.with_local_socket(address, path);
        self
    }

    /// The Web UI and CLI profiles whose password still sits in an external plaintext
    /// file instead of a sealed record, as `(router id, file)`.
    ///
    /// # Errors
    ///
    /// Returns registry lock or credential path errors.
    #[inline]
    pub fn external_password_files(&self) -> Result<Vec<(String, PathBuf)>, RegistryError> {
        let mut external = Vec::new();
        for entry in self.list()? {
            if !matches!(entry.source, ProfileSource::State) {
                continue;
            }
            let Some(file) = entry.profile.password_file else {
                continue;
            };
            let managed = match &self.credentials {
                Some(store) => store.manages(&entry.profile.id, CredentialKind::Password, &file)?,
                None => false,
            };
            if !managed {
                external.push((entry.profile.id, file));
            }
        }
        Ok(external)
    }

    /// Follows changes of the profile set (create, update, delete, reload): the value is a
    /// generation counter bumped after each change, so a receiver re-reads
    /// [`RouterRegistry::list`] whenever it changes.
    #[must_use]
    #[inline]
    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Tells every change receiver that the profile set changed.
    fn changed(&self) {
        self.changes
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// Attaches an observer to every client and detection session created from now on.
    #[must_use]
    #[inline]
    pub fn with_rci_observers(mut self, factory: RciObserverFactory) -> Self {
        self.observers = Some(factory);
        self
    }

    /// The observer of router `id`, when a factory is attached.
    fn observer(&self, id: &str) -> Option<Arc<dyn RciObserver>> {
        self.observers.as_ref().map(|factory| factory(id))
    }

    /// Lists merged profiles, with config definitions taking precedence on id collisions.
    ///
    /// # Errors
    ///
    /// Returns state errors when `routers.json` is unreadable.
    #[inline]
    pub fn list(&self) -> Result<Vec<RegistryEntry>, RegistryError> {
        let config = self.config.read().map_err(lock_error)?;
        let profiles = self.profiles.read().map_err(lock_error)?;
        Ok(profiles
            .values()
            .map(|profile| RegistryEntry {
                profile: profile.clone(),
                source: if config.contains_key(&profile.id) {
                    ProfileSource::Config
                } else {
                    ProfileSource::State
                },
            })
            .collect())
    }

    /// Gets a merged profile.
    ///
    /// # Errors
    ///
    /// Returns state errors or [`RegistryError::NotFound`].
    #[inline]
    pub fn get(&self, id: &str) -> Result<RegistryEntry, RegistryError> {
        self.list()?
            .into_iter()
            .find(|entry| entry.profile.id == id)
            .ok_or_else(|| RegistryError::NotFound { id: id.to_owned() })
    }

    /// The name people read for router `id`: its label, or the id itself when it has
    /// none, is unknown or the profile set is unreadable. Never a key: logs, metrics,
    /// audit records and `--router` keep the id.
    #[must_use]
    #[inline]
    pub fn display_name(&self, id: &str) -> String {
        self.profiles
            .read()
            .ok()
            .and_then(|profiles| {
                profiles
                    .get(id)
                    .map(|profile| profile.display_name().to_owned())
            })
            .unwrap_or_else(|| id.to_owned())
    }

    /// Creates a mutable state profile.
    ///
    /// # Errors
    ///
    /// Returns permission, validation, duplicate, or state errors.
    // NOT cancel-safe: dropped while `routers.json` is written, the write still completes on the
    // blocking pool but the profile is not loaded; cancelled at the client-cache lock, the profile
    // is already stored and loaded but no stale client is evicted and no change notification is
    // sent.
    #[inline]
    pub async fn create(
        &self,
        role: &Role,
        profile: ManagedRouterProfile,
    ) -> Result<(), RegistryError> {
        authorize(role, Permission::ManageRouters, &profile.id)?;
        profile.validate()?;
        if self
            .config
            .read()
            .map_err(lock_error)?
            .contains_key(&profile.id)
        {
            return Err(RegistryError::AlreadyExists { id: profile.id });
        }
        let id = profile.id.clone();
        let loaded = profile.clone();
        let store = self.store.clone();
        let target = id.clone();
        let inserted = blocking::run(self.store.dir(), move || {
            store.update::<RoutersDocument, _, _>(|document| {
                if document.routers.iter().any(|entry| entry.id == target) {
                    false
                } else {
                    document.routers.push(profile);
                    true
                }
            })
        })
        .await?;
        if !inserted {
            return Err(RegistryError::AlreadyExists { id });
        }
        drop(
            self.profiles
                .write()
                .map_err(lock_error)?
                .insert(id.clone(), loaded),
        );
        drop(self.clients.lock().await.remove(&id));
        self.read_clients.forget(&id);
        self.changed();
        Ok(())
    }

    /// Replaces a mutable state profile.
    ///
    /// # Errors
    ///
    /// Returns permission, validation, config-defined, missing, or state errors.
    // NOT cancel-safe: dropped while `routers.json` is written, the write still completes on the
    // blocking pool but the new profile is not loaded; cancelled at the client-cache lock, the new
    // profile is stored and loaded but the client built from the old one stays cached and no
    // change notification is sent.
    #[inline]
    pub async fn update(
        &self,
        role: &Role,
        profile: ManagedRouterProfile,
    ) -> Result<(), RegistryError> {
        authorize(role, Permission::ManageRouters, &profile.id)?;
        profile.validate()?;
        if self
            .config
            .read()
            .map_err(lock_error)?
            .contains_key(&profile.id)
        {
            return Err(RegistryError::ConfigDefined { id: profile.id });
        }
        let id = profile.id.clone();
        let loaded = profile.clone();
        let store = self.store.clone();
        let target = id.clone();
        let replaced = blocking::run(self.store.dir(), move || {
            store.update::<RoutersDocument, _, _>(|document| {
                let stored = document.routers.iter_mut().find(|entry| entry.id == target);
                let found = stored.is_some();
                if let Some(entry) = stored {
                    *entry = profile;
                }
                found
            })
        })
        .await?;
        if !replaced {
            return Err(RegistryError::NotFound { id });
        }
        drop(
            self.profiles
                .write()
                .map_err(lock_error)?
                .insert(id.clone(), loaded),
        );
        drop(self.clients.lock().await.remove(&id));
        self.read_clients.forget(&id);
        self.changed();
        Ok(())
    }

    /// Deletes a mutable state profile.
    ///
    /// # Errors
    ///
    /// Returns permission, config-defined, missing, or state errors.
    // NOT cancel-safe: dropped while `routers.json` is written, the removal still completes on the
    // blocking pool but the profile stays loaded; cancelled at the client-cache lock, the profile
    // is already removed but its cached client stays and no change notification is sent.
    #[inline]
    pub async fn delete(&self, role: &Role, id: &str) -> Result<(), RegistryError> {
        authorize(role, Permission::ManageRouters, id)?;
        if self.config.read().map_err(lock_error)?.contains_key(id) {
            return Err(RegistryError::ConfigDefined { id: id.to_owned() });
        }
        let store = self.store.clone();
        let target = id.to_owned();
        let removed = blocking::run(self.store.dir(), move || {
            store.update::<RoutersDocument, _, _>(|document| {
                let before = document.routers.len();
                document.routers.retain(|entry| entry.id != target);
                document.routers.len() != before
            })
        })
        .await?;
        if !removed {
            return Err(RegistryError::NotFound { id: id.to_owned() });
        }
        drop(self.profiles.write().map_err(lock_error)?.remove(id));
        drop(self.clients.lock().await.remove(id));
        self.read_clients.forget(id);
        self.changed();
        Ok(())
    }

    /// The state directory holding the stored profiles; router removal wipes the router's
    /// other state files there too.
    #[inline]
    #[must_use]
    pub const fn state(&self) -> &StateStore {
        &self.store
    }

    /// The outbound policy every client of this registry dials through; SSH to Entware
    /// admits its addresses with the same policy.
    #[inline]
    #[must_use]
    pub const fn outbound(&self) -> &OutboundPolicy {
        &self.outbound
    }

    /// Returns the one lazily constructed shared client for a profile.
    ///
    /// The client is built in the router's own slot, outside the lock of the slot map, so
    /// a slow credential read or DNS lookup holds up only callers of the same router.
    ///
    /// # Errors
    ///
    /// Returns profile, credential, policy, or transport errors.
    // cancel-safe: dropped, it abandons DNS resolution or a credential read whose results are
    // discarded; nothing is sent, the slot stays empty and the next caller builds the client.
    #[inline]
    pub async fn client(&self, id: &str) -> Result<Arc<RciClient>, RegistryError> {
        drop(self.get(id)?);
        let slot = Arc::clone(self.clients.lock().await.entry(id.to_owned()).or_default());
        let client = slot
            .get_or_try_init(async || {
                let profile = self.get(id)?.profile;
                self.connect_client(&profile, CredentialUse::Primary)
                    .await
                    .map(Arc::new)
            })
            .await?;
        Ok(Arc::clone(client))
    }

    /// The saved-state comparisons of every router, shared by all surfaces of the process.
    #[inline]
    #[must_use]
    pub const fn saved_states(&self) -> &SavedStates {
        &self.saved_states
    }

    /// Returns the shared read-only client of a profile with a read-only login, otherwise
    /// the shared client.
    ///
    /// The read-only client is built once per router, like [`Self::client`], and signs in
    /// once; it is replaced whenever the profile changes and signed out at [`Self::shutdown`].
    ///
    /// # Errors
    ///
    /// Returns profile, credential, policy, or transport errors; after [`Self::shutdown`] a
    /// read-only profile answers [`RciError::Cancelled`].
    // cancel-safe: dropped, it abandons DNS resolution or a credential read whose results are
    // discarded; nothing is sent, the slot stays empty and the next caller builds the client.
    #[inline]
    pub async fn poll_client(&self, id: &str) -> Result<Arc<RciClient>, RegistryError> {
        let profile = self.get(id)?.profile;
        if profile.read_login.is_none() {
            return self.client(id).await;
        }
        let slot = self
            .read_clients
            .slot(id)
            .ok_or(RegistryError::Rci(RciError::Cancelled))?;
        let client = slot
            .get_or_try_init(async || {
                let current = self.get(id)?.profile;
                self.connect_client(&current, CredentialUse::ReadOnly)
                    .await
                    .map(Arc::new)
            })
            .await?;
        Ok(Arc::clone(client))
    }

    /// Signs the cached read-only polling sessions out of their routers, each within a
    /// bounded wait, and stops handing out read-only clients.
    ///
    /// A router that does not answer is logged and left to expire the session itself.
    // NOT cancel-safe: cancelled midway, some sessions stay open on their routers.
    #[inline]
    pub async fn shutdown(&self) {
        self.read_clients.close().await;
    }

    /// Authenticates and detects one profile without adding it to the registry.
    ///
    /// # Errors
    ///
    /// Returns profile, credential, authentication, detection, or policy errors.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, every router operation is a read.
    #[inline]
    pub async fn test_connection(
        &self,
        profile: &ManagedRouterProfile,
    ) -> Result<RouterInfo, RegistryError> {
        profile.validate()?;
        let credentials = self.credentials(profile, CredentialUse::Primary)?;
        let options = auth::options(self.credentials.as_deref(), profile, CredentialUse::Primary)?;
        self.detect_with(profile, credentials, options).await
    }

    /// Authenticates with `secret` instead of the profile's credential file and detects
    /// the router without adding it to the registry, so a form can test credentials that
    /// are not stored yet. `secret` is the token when the profile's sign-in mode is
    /// `token`, otherwise the password; nothing is stored.
    ///
    /// # Errors
    ///
    /// Returns profile, authentication, detection, or policy errors.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, every router operation is a read.
    #[inline]
    pub async fn test_connection_with(
        &self,
        profile: &ManagedRouterProfile,
        secret: SecretString,
    ) -> Result<RouterInfo, RegistryError> {
        profile.validate()?;
        let mut options = auth::mode_options(profile.auth);
        let credentials = if profile.auth == RouterAuth::Token {
            options.experimental_token = Some(secret);
            Credentials::new(profile.login.clone(), SecretString::from(String::new()))
        } else {
            Credentials::new(profile.login.clone(), secret)
        };
        self.detect_with(profile, credentials, options).await
    }

    /// The outbound policy every router connection passes, for checking a target before
    /// a profile is stored.
    #[must_use]
    #[inline]
    pub const fn outbound_policy(&self) -> &OutboundPolicy {
        &self.outbound
    }

    /// Reloads config-defined and state-defined profiles, invalidating clients whose
    /// effective profile changed or disappeared.
    ///
    /// # Errors
    ///
    /// Returns profile validation, state storage, or registry lock errors.
    // NOT cancel-safe: cancelled at the client-cache lock, the new profiles are live while stale
    // cached clients remain and no change notification is sent.
    #[inline]
    pub async fn reload(&self, config: &Config) -> Result<usize, RegistryError> {
        let replacement = config_profiles(&config.routers)?;
        let state_profiles = read_state_profiles(&self.store)?;
        let previous = self.profiles.read().map_err(lock_error)?.clone();
        let current = merged_profiles(&replacement, &state_profiles);
        let changed = previous
            .iter()
            .filter_map(|(id, profile)| (current.get(id) != Some(profile)).then_some(id.clone()))
            .chain(
                current
                    .keys()
                    .filter(|id| !previous.contains_key(*id))
                    .cloned(),
            )
            .collect::<Vec<_>>();
        *self.config.write().map_err(lock_error)? = replacement;
        *self.profiles.write().map_err(lock_error)? = current;
        let mut clients = self.clients.lock().await;
        for id in &changed {
            drop(clients.remove(id));
        }
        drop(clients);
        for id in &changed {
            self.read_clients.forget(id);
        }
        if !changed.is_empty() {
            self.changed();
        }
        Ok(changed.len())
    }

    /// Detects a registered router using its read-only credentials when available.
    ///
    /// # Errors
    ///
    /// Returns profile, credential, authentication, detection, or policy errors.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, every router operation is a read.
    #[inline]
    pub async fn poll_info(&self, id: &str) -> Result<RouterInfo, RegistryError> {
        self.poll_client(id)
            .await?
            .detect()
            .await
            .map_err(RegistryError::from)
    }

    /// Opens a policy-checked session with `credentials` under the authentication policy
    /// `auth` and detects the router.
    ///
    /// # Errors
    /// [`RegistryError`] for a profile that cannot be turned into a client, or a refused,
    /// failed or rejected router session.
    // NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
    // router session. Apart from that, every router operation is a read.
    async fn detect_with(
        &self,
        profile: &ManagedRouterProfile,
        credentials: Credentials,
        auth: RciAuthOptions,
    ) -> Result<RouterInfo, RegistryError> {
        let mut options = RciClientOptions::default().with_log_id(profile.id.clone());
        options.outbound = self.outbound.clone();
        options.tls = tls_mode(&profile.tls)?;
        options.budget = Some(self.budgets.get(&profile.id).await);
        options.auth = auth;
        options.auth.max_argon2_iterations = self.argon2_max_iterations;
        RciClient::connect_with(router_url(profile)?, credentials, options)
            .await?
            .detect()
            .await
            .map_err(RegistryError::from)
    }

    /// Connects one client with the selected credential pair; the credential files and
    /// sealed records are read on the blocking pool.
    ///
    /// # Errors
    /// [`RegistryError`] for a bad TLS pin or URL, a credential that cannot be read, or a
    /// failed connection.
    // cancel-safe: dropped, it abandons DNS resolution or a credential read whose results are
    // discarded; nothing is sent, and the only stored state is the router's shared request
    // budget, which is created whole.
    async fn connect_client(
        &self,
        profile: &ManagedRouterProfile,
        credential_use: CredentialUse,
    ) -> Result<RciClient, RegistryError> {
        let mut options = RciClientOptions::default().with_log_id(profile.id.clone());
        options.outbound = self.outbound.clone();
        options.tls = tls_mode(&profile.tls)?;
        options.observer = self.observer(&profile.id);
        options.budget = Some(self.budgets.get(&profile.id).await);
        let shared_store = self.credentials.clone();
        let owned = profile.clone();
        let (auth, credentials) = spawn_blocking(move || {
            let store = shared_store.as_deref();
            Ok::<_, RegistryError>((
                auth::options(store, &owned, credential_use)?,
                credentials(store, &owned, credential_use)?,
            ))
        })
        .await
        .map_err(|_join_error| RegistryError::CredentialRead)??;
        options.auth = auth;
        options.auth.max_argon2_iterations = self.argon2_max_iterations;
        RciClient::connect_with(router_url(profile)?, credentials, options)
            .await
            .map_err(RegistryError::from)
    }

    /// Reads operator-managed files directly and opens kcc-managed sealed records.
    ///
    /// # Errors
    /// [`RegistryError`] when the profile lacks the credential or it cannot be read or
    /// opened.
    fn credentials(
        &self,
        profile: &ManagedRouterProfile,
        credential_use: CredentialUse,
    ) -> Result<Credentials, RegistryError> {
        credentials(self.credentials.as_deref(), profile, credential_use)
    }
}

/// Reads operator-managed files directly and opens kcc-managed sealed records.
///
/// # Errors
/// [`RegistryError`] when the profile lacks the credential or it cannot be read or opened.
fn credentials(
    store: Option<&CredentialStore>,
    profile: &ManagedRouterProfile,
    credential_use: CredentialUse,
) -> Result<Credentials, RegistryError> {
    if matches!(credential_use, CredentialUse::Primary) && profile.password_file.is_none() {
        return Ok(Credentials::new(
            profile.login.clone(),
            SecretString::from(String::new()),
        ));
    }
    let (login, path) = credential_parts(profile, credential_use)?;
    let kind = match credential_use {
        CredentialUse::Primary => CredentialKind::Password,
        CredentialUse::ReadOnly => CredentialKind::ReadPassword,
    };
    let secret = stored::secret(store, &profile.id, kind, path)?;
    Ok(Credentials::new(login.to_owned(), secret))
}

/// Credential pair selected for a client.
#[derive(Clone, Copy)]
enum CredentialUse {
    /// Primary management credentials.
    Primary,
    /// Optional read-only polling credentials.
    ReadOnly,
}

/// Converts and validates all config-defined profiles.
///
/// # Errors
/// [`RegistryError::InvalidProfile`] for a profile that breaks a rule,
/// [`RegistryError::AlreadyExists`] for a repeated id.
fn config_profiles(
    profiles: &[RouterProfile],
) -> Result<BTreeMap<String, ManagedRouterProfile>, RegistryError> {
    let mut converted = BTreeMap::new();
    for profile in profiles {
        let entry = rules::from_config(profile);
        entry.validate()?;
        if converted.insert(entry.id.clone(), entry).is_some() {
            return Err(RegistryError::AlreadyExists {
                id: profile.name.clone(),
            });
        }
    }
    Ok(converted)
}

/// Produces the effective profile map with config definitions taking precedence.
fn merged_profiles(
    config: &BTreeMap<String, ManagedRouterProfile>,
    state: &[ManagedRouterProfile],
) -> BTreeMap<String, ManagedRouterProfile> {
    let mut merged = state
        .iter()
        .map(|profile| (profile.id.clone(), profile.clone()))
        .collect::<BTreeMap<_, _>>();
    for (id, profile) in config {
        drop(merged.insert(id.clone(), profile.clone()));
    }
    merged
}

/// Reads and validates mutable profiles from the state store.
///
/// # Errors
/// [`RegistryError`] when `routers.json` cannot be read or parsed, or holds a profile that
/// breaks a rule.
fn read_state_profiles(store: &StateStore) -> Result<Vec<ManagedRouterProfile>, RegistryError> {
    let document = store.read::<RoutersDocument>()?.unwrap_or_default();
    for profile in &document.routers {
        profile.validate()?;
    }
    Ok(document.routers)
}

/// Converts a poisoned profile lock into the registry's stable error surface.
fn lock_error<T>(_error: PoisonError<T>) -> RegistryError {
    RegistryError::ProfileLock
}

/// Reads the selected credentials.
///
/// # Errors
/// [`RegistryError::InvalidProfile`] when the profile has no file for the selected
/// credential.
fn credential_parts(
    profile: &ManagedRouterProfile,
    credential_use: CredentialUse,
) -> Result<(&str, &PathBuf), RegistryError> {
    let (login, path) = match credential_use {
        CredentialUse::Primary => (
            profile.login.as_str(),
            profile
                .password_file
                .as_ref()
                .ok_or_else(|| RegistryError::InvalidProfile {
                    reason: "password_file is missing".to_owned(),
                })?,
        ),
        CredentialUse::ReadOnly => (
            profile
                .read_login
                .as_deref()
                .ok_or_else(|| RegistryError::InvalidProfile {
                    reason: "read_login is missing".to_owned(),
                })?,
            profile
                .read_password_file
                .as_ref()
                .ok_or_else(|| RegistryError::InvalidProfile {
                    reason: "read_password_file is missing".to_owned(),
                })?,
        ),
    };
    Ok((login, path))
}

/// Converts a profile URL into the protocol origin type.
///
/// # Errors
/// [`RegistryError::InvalidProfile`] when the URL is not a router origin.
fn router_url(profile: &ManagedRouterProfile) -> Result<RouterUrl, RegistryError> {
    RouterUrl::from_str(profile.url.as_str()).map_err(|_error| RegistryError::InvalidProfile {
        reason: "url is not a valid router origin".to_owned(),
    })
}

/// Converts the settings TLS shape into the RCI TLS policy.
///
/// # Errors
/// [`RegistryError::InvalidProfile`] for a pin that is not 64 hex digits.
fn tls_mode(tls: &RouterTls) -> Result<TlsMode, RegistryError> {
    match tls {
        RouterTls::Verify => Ok(TlsMode::Verify),
        RouterTls::PinSha256(encoded) => {
            let invalid = |reason: &str| RegistryError::InvalidProfile {
                reason: reason.to_owned(),
            };
            let mut bytes = [0_u8; 32];
            let (pairs, []) = encoded.as_bytes().as_chunks::<2>() else {
                return Err(invalid("TLS pin must be 64 hex digits"));
            };
            if pairs.len() != bytes.len() {
                return Err(invalid("TLS pin must be 64 hex digits"));
            }
            for (byte, pair) in bytes.iter_mut().zip(pairs) {
                *byte = str::from_utf8(pair)
                    .ok()
                    .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                    .ok_or_else(|| invalid("TLS pin must be hexadecimal"))?;
            }
            Ok(TlsMode::PinSha256(bytes))
        }
    }
}

/// Enforces an application permission and router scope.
///
/// # Errors
/// [`RegistryError::PermissionDenied`] when `role` lacks `permission` or its router scope
/// does not admit `router`.
#[inline]
pub fn authorize(role: &Role, permission: Permission, router: &str) -> Result<(), RegistryError> {
    if !role.grants(permission) || !scope_matches(&role.router_scope, router) {
        return Err(RegistryError::PermissionDenied {
            router: router.to_owned(),
        });
    }
    Ok(())
}

/// Whether router scope `patterns` admit router id `value`.
///
/// An empty list admits every router. Each pattern is case-sensitive, and `*` matches
/// any run of characters, the empty one included. This differs from the kit's MCP host
/// matching, which ignores case and admits nothing for an empty list; kcc never gives
/// the kit a pattern where that differs, because router ids and the globs the Web UI
/// accepts are lowercase and custom roles cannot have an empty scope.
#[must_use]
#[inline]
pub fn scope_matches(patterns: &[String], value: &str) -> bool {
    patterns.is_empty() || patterns.iter().any(|pattern| glob_matches(pattern, value))
}

/// Matches one `*`-only glob.
pub(crate) fn glob_matches(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let pieces = pattern.split('*').collect::<Vec<_>>();
    if pieces.len() == 1 {
        return pattern == value;
    }
    let mut remainder = value;
    for (index, piece) in pieces.iter().enumerate() {
        if piece.is_empty() {
            continue;
        }
        if index == 0 && !pattern.starts_with('*') {
            let Some(rest) = remainder.strip_prefix(piece) else {
                return false;
            };
            remainder = rest;
        } else if index == pieces.len().saturating_sub(1) && !pattern.ends_with('*') {
            return remainder.ends_with(piece);
        } else if let Some((_skipped, rest)) = remainder.split_once(piece) {
            remainder = rest;
        } else {
            return false;
        }
    }
    true
}
