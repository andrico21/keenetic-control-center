//! A supervisor over real kit servers on loopback ports.
//!
//! kcc.toml text, state, Web UI, metrics, the live handler and the reload fan-out are built
//! without `Services::open`, which would read the process's master key.

extern crate alloc;

use alloc::sync::Arc;
use core::net::SocketAddr;
use std::io;

use arc_swap::ArcSwap;
use kcc_app::{
    api_keys::{create_api_key, expose_created_key},
    audit::AuditLog,
    mcp_settings::{
        Candidate, Effective, EnvOverrides, McpBase, commit,
        document::{McpOverrides, McpSettingsDocument},
    },
    permissions::{Role, load_roles},
    persist::StateStore,
    settings::McpConfig,
};
use kcc_mcp::KccMcp;
use kcc_telemetry::metrics::{instrumentation::SelfMetrics, service::MetricsExporter};
use kcc_testkit::tls;
use kcc_web::admin::TransportReload;
use tempfile::TempDir;
use tokio::{sync::oneshot, task::JoinHandle};
use tokio_util::sync::CancellationToken;

use super::{
    TestResult,
    ports::{PORT_ATTEMPTS, config, free_port},
    services::{handler, web},
};
use crate::{
    server::readiness_check,
    server_error::ServerError,
    server_listeners::{
        ListenerSupervisor,
        build::Shared,
        supervisor::{Hook, Supervisor, Windows},
    },
    server_metrics::Metrics,
};

/// The Web password of `alice`.
pub(super) const PASSWORD: &str = "correct horse battery staple";

/// What one start attempt observed.
enum Attempt {
    /// The fixture serves.
    Started(Box<Fixture>),
    /// A port the attempt picked was not bound; why.
    NotBound(String),
}

/// What a fixture starts with.
#[derive(Default)]
pub(super) struct Setup {
    /// Extra `[mcp]` lines.
    pub(super) mcp: String,
    /// Enables `[mcp.dedicated]` on a port the fixture picks.
    pub(super) dedicated: bool,
    /// Extra kcc.toml text after `[mcp]` (for `[mcp.dedicated]` and the like).
    pub(super) tail: String,
    /// Extra `[server]` lines.
    pub(super) server: String,
    /// Overrides saved on the Web before the start.
    pub(super) saved: Option<McpOverrides>,
    /// The test hook.
    pub(super) hook: Hook,
    /// Shorter windows.
    pub(super) windows: Option<Windows>,
    /// The metrics address, when the test must know it before the start.
    pub(super) metrics: Option<SocketAddr>,
}

/// A running supervisor and what the tests reach it with.
pub(super) struct Fixture {
    /// The state directory.
    pub(super) state: StateStore,
    /// kcc.toml's `[mcp]`.
    base: McpBase,
    /// The administrator role.
    admin: Role,
    /// An admin API key.
    pub(super) key: String,
    /// The queue of changes.
    pub(super) supervisor: ListenerSupervisor,
    /// The handler new sessions clone.
    pub(super) live: Arc<ArcSwap<KccMcp>>,
    /// The reload fan-out.
    pub(super) reload: Arc<TransportReload>,
    /// What the generations are built from.
    pub(super) shared: Arc<Shared>,
    /// The metrics address.
    pub(super) metrics: SocketAddr,
    /// Fires the termination.
    pub(super) terminate: CancellationToken,
    /// The supervisor task.
    pub(super) serving: JoinHandle<Result<(), ServerError>>,
    /// The first main generation's address, as the state watcher gets it.
    pub(super) first: oneshot::Receiver<SocketAddr>,
    /// Keeps the files.
    _directory: TempDir,
}

impl Fixture {
    /// Starts a supervisor as `setup` says, with `toolsets = ["core", "raw"]`,
    /// `allow_destructive = true`, Web UI and metrics, and `server.shutdown_timeout = 1 s`,
    /// on ports [`free_port`] picks.
    pub(super) async fn start(setup: Setup) -> TestResult<Self> {
        Self::start_picking(&setup, &mut free_port).await
    }

    /// As [`Fixture::start`], with the ports `pick` returns, in this order: main, metrics
    /// (unless `setup.metrics`), dedicated (when `setup.dedicated`).
    ///
    /// Todo 24 follow-up (CI flake): a picked port can be taken before the supervisor
    /// binds it. A start whose main bind finds its port in use, or whose dedicated listener
    /// was skipped on its picked port, is stopped and tried again on fresh ports, at most
    /// [`PORT_ATTEMPTS`] times; a port the test chose itself is never retried.
    pub(super) async fn start_picking<F>(setup: &Setup, pick: &mut F) -> TestResult<Self>
    where
        F: FnMut() -> TestResult<u16>,
    {
        tls::install_default();
        let mut last = String::new();
        for _attempt in 0..PORT_ATTEMPTS {
            match Box::pin(Self::attempt(setup, pick)).await? {
                Attempt::Started(fixture) => return Ok(*fixture),
                Attempt::NotBound(reason) => last = reason,
            }
        }
        Err(
            format!("each of {PORT_ATTEMPTS} starts could not bind a port it picked: {last}")
                .into(),
        )
    }

    /// One start on freshly picked ports.
    async fn attempt<F>(setup: &Setup, pick: &mut F) -> TestResult<Attempt>
    where
        F: FnMut() -> TestResult<u16>,
    {
        let directory = TempDir::new()?;
        let state = StateStore::open(&directory.path().join("state"))?;
        let (config, metrics) = config(setup, pick)?;
        let roles = load_roles(&state)?;
        let admin = roles
            .iter()
            .find(|role| role.name == "admin")
            .cloned()
            .ok_or("no admin role")?;
        let created = create_api_key(
            &state,
            &admin,
            "probe".to_owned(),
            "admin".to_owned(),
            0,
            None,
        )?;
        let base = McpBase::new(&config, &EnvOverrides::default());
        if let Some(saved) = &setup.saved {
            commit(
                &state,
                &base.plan_update(&state, &admin, saved, &|_name| Some(false))?,
            )?;
        }
        let effective = base.effective(&state)?;
        let audit = AuditLog::spawn(&state)?;
        let (handler, poller) = handler(&state, (&effective, &audit), (&roles, &admin)).await?;
        let reload = Arc::new(TransportReload::new(
            state.clone(),
            handler.tool_specs().to_vec(),
        ));
        let live = Arc::new(ArcSwap::from_pointee(handler));
        let web = web(&state, &config, &audit, (roles, &admin))?;
        let exporter = Arc::new(MetricsExporter::new(
            poller,
            &config.metrics,
            SelfMetrics::new("test")?,
        )?);
        let shared = Arc::new(Shared {
            readiness: readiness_check(state.dir().to_owned(), audit),
            state: state.clone(),
            web: Some(web),
            metrics: Some(Metrics::new(exporter, metrics)),
            live: Arc::clone(&live),
            reload: Arc::clone(&reload),
            sign_in: None,
            config,
        });
        let (supervisor, queue, status) = ListenerSupervisor::channel();
        let (ready, first) = oneshot::channel();
        let started = match Box::pin(
            Supervisor::new(Arc::clone(&shared), effective, status)
                .with(setup.windows.unwrap_or_default(), setup.hook.clone())
                .start(ready),
        )
        .await
        {
            Ok(started) => started,
            Err(ServerError::Bind {
                address: _,
                port: _,
                source,
            }) if source.kind() == io::ErrorKind::AddrInUse => {
                return Ok(Attempt::NotBound(source.to_string()));
            }
            Err(error) => return Err(error.into()),
        };
        let terminate = CancellationToken::new();
        let fired = terminate.clone();
        let serving = tokio::spawn(started.serve(queue, async move { fired.cancelled().await }));
        let fixture = Self {
            state,
            base,
            admin,
            key: expose_created_key(&created).to_owned(),
            supervisor,
            live,
            reload,
            shared,
            metrics,
            terminate,
            serving,
            first,
            _directory: directory,
        };
        let serves = fixture.supervisor.status();
        if setup.dedicated && serves.dedicated.is_none() {
            let reason = serves.skipped.unwrap_or_default();
            fixture.stop().await??;
            return Ok(Attempt::NotBound(reason));
        }
        Ok(Attempt::Started(Box::new(fixture)))
    }

    /// The candidate setting what `change` sets, planned on the current settings.
    pub(super) fn plan(&self, change: &McpOverrides) -> TestResult<Candidate> {
        self.plan_on(&self.state, change)
    }

    /// The candidate setting what `change` sets, planned on `state`'s settings.
    pub(super) fn plan_on(
        &self,
        state: &StateStore,
        change: &McpOverrides,
    ) -> TestResult<Candidate> {
        Ok(self
            .base
            .plan_update(state, &self.admin, change, &|_name| Some(false))?)
    }

    /// The main listener's address.
    pub(super) fn main(&self) -> TestResult<SocketAddr> {
        Ok(self
            .supervisor
            .status()
            .main
            .ok_or("no main listener")?
            .address)
    }

    /// The dedicated listener's address.
    pub(super) fn dedicated(&self) -> TestResult<SocketAddr> {
        Ok(self
            .supervisor
            .status()
            .dedicated
            .ok_or("no dedicated listener")?
            .address)
    }

    /// `mcp_settings.json`'s revision (0 when absent).
    pub(super) fn revision(&self) -> TestResult<u64> {
        Ok(self
            .state
            .read::<McpSettingsDocument>()?
            .unwrap_or_default()
            .revision)
    }

    /// The effective settings with their sources, as `mcp_settings.json` gives them now.
    pub(super) fn effective(&self) -> TestResult<Effective> {
        Ok(self.base.effective(&self.state)?)
    }

    /// The effective settings `mcp_settings.json` gives now.
    pub(super) fn saved(&self) -> TestResult<McpConfig> {
        Ok(self.base.effective(&self.state)?.into_settings())
    }

    /// Fires the termination and waits until the supervisor returned.
    pub(super) async fn stop(self) -> TestResult<Result<(), ServerError>> {
        self.terminate.cancel();
        Ok(self.serving.await?)
    }
}
