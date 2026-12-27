//! Shared state and the axum handlers of the fake router.

use alloc::{collections::BTreeMap, sync::Arc};
use core::{
    fmt, iter, slice,
    str::from_utf8,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Duration,
};
use std::sync::{Mutex, MutexGuard, PoisonError};

use axum::{
    Extension, Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse as _, Response},
    routing::{any, get, post, put},
};
use kcc_catalog::Catalog;
use rand::RngExt as _;
use serde_json::{Map, Value};
use tokio::{sync::watch, time::sleep};
use zeroize::Zeroizing;

use crate::{
    FaultInjection, HelpSource, RequestRecord,
    components::Components,
    config_state::{ConfigState, unknown},
    connection_fault,
    entware_install::Installer,
    failsafe::{Armed, FailSafe, ScheduledReboot},
    firmware_update::FirmwareUpdate,
    help, help_catalog,
    inflight::Counter,
    migration::{Fixture as MigrationFixture, State as MigrationState},
    ndw2,
    stall::Gate,
    time::Clock,
    tree::{self, Selector},
};

/// The restored configuration backup the `system backup` actions end.
mod backup;

/// Session continuation of background commands.
#[path = "server/continuation.rs"]
mod continuation;
/// The simulated file system of the file manager commands.
#[path = "server/files.rs"]
mod files;
/// The one-shot `show log` read.
#[path = "server/log_once.rs"]
mod log_once;
/// Simulated media initialization.
#[path = "server/media_init.rs"]
mod media_init;
/// Parser interception before ordinary command dispatch.
#[path = "server/parse_command.rs"]
mod parse_command;
/// Captured answers the fake replays.
#[path = "server/replay.rs"]
mod replay;

/// `show rc` answers for top-level nodes the running configuration lacks.
#[path = "server/rc_absent.rs"]
mod rc_absent;
/// The sanitized request log.
#[path = "server/request_log.rs"]
mod request_log;

/// Largest accepted request body; RCI limits POST bodies to about a megabyte.
pub(crate) const MAX_BODY_BYTES: usize = 1024 * 1024;

/// OWASP response headers (http-services overlay), set on every response.
const SECURITY_HEADERS: [(&str, &str); 12] = [
    (
        "strict-transport-security",
        "max-age=63072000; includeSubDomains",
    ),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "deny"),
    (
        "content-security-policy",
        "default-src 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests",
    ),
    ("referrer-policy", "no-referrer"),
    (
        "permissions-policy",
        "accelerometer=(), camera=(), geolocation=(), microphone=()",
    ),
    ("cross-origin-embedder-policy", "require-corp"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("cache-control", "no-store, max-age=0"),
    ("x-dns-prefetch-control", "off"),
    ("x-permitted-cross-domain-policies", "none"),
];

/// A router user.
#[derive(Clone)]
pub(crate) struct Account {
    /// Login name.
    login: String,
    /// `md5hex(login:realm:password)`.
    ha1: Zeroizing<String>,
    /// User tags reported by `whoami`.
    tags: Vec<String>,
}

impl Account {
    /// A user whose secret is `ha1`.
    pub(crate) const fn new(login: String, ha1: Zeroizing<String>, tags: Vec<String>) -> Self {
        Self { login, ha1, tags }
    }
}

impl fmt::Debug for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Account")
            .field("login", &self.login)
            .field("ha1", &"[REDACTED]")
            .field("tags", &self.tags)
            .finish()
    }
}

/// One `/auth` session.
#[derive(Debug)]
struct Session {
    /// The challenge issued with this session.
    challenge: String,
    /// The authenticated login, once `POST /auth` succeeded.
    login: Option<String>,
    /// Clock reading of the last request that used this session.
    last_seen: Duration,
}

/// The authenticated login, handed from the session middleware to the handlers.
#[derive(Debug, Clone)]
struct Login(String);

/// One supported simulated background-process kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProcessKind {
    /// Router system log.
    Log,
    /// IPv4 ping.
    Ping,
    /// IPv6 ping.
    Ping6,
    /// Route trace.
    Traceroute,
    /// Address-resolution ping.
    Arping,
    /// Throughput measurement.
    Iperf3,
    /// Mesh system log.
    MwsLog,
}

impl ProcessKind {
    /// Parses the resource path of a supported process kind.
    fn from_path(path: &str) -> Option<Self> {
        match path {
            "show/log" => Some(Self::Log),
            "tools/ping" => Some(Self::Ping),
            "tools/ping6" => Some(Self::Ping6),
            "tools/traceroute" => Some(Self::Traceroute),
            "tools/arping" => Some(Self::Arping),
            "tools/iperf3" => Some(Self::Iperf3),
            "mws/log" => Some(Self::MwsLog),
            _ => None,
        }
    }

    /// Stable process kind name returned on the wire.
    const fn name(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Ping => "ping",
            Self::Ping6 => "ping6",
            Self::Traceroute => "traceroute",
            Self::Arping => "arping",
            Self::Iperf3 => "iperf3",
            Self::MwsLog => "mws-log",
        }
    }

    /// Deterministic completed reply for this process kind.
    fn reply(self) -> Value {
        match self {
            Self::Log | Self::MwsLog => Value::Null,
            Self::Ping => serde_json::json!([1, 2, 3]),
            Self::Ping6 => serde_json::json!(["2001:db8::1", "2001:db8::1"]),
            Self::Traceroute => serde_json::json!([
                {"hop":1,"address":"192.0.2.1"},
                {"hop":2,"address":"198.51.100.1"}
            ]),
            Self::Arping => serde_json::json!([{"address":"192.0.2.1","mac":"02:00:00:00:00:01"}]),
            Self::Iperf3 => serde_json::json!({"bits_per_second":100_000_000_u64}),
        }
    }
}

/// Mutable state of one simulated background process.
#[derive(Debug)]
struct Process {
    /// Process command kind.
    kind: ProcessKind,
    /// Remaining continued polls before completion.
    remaining: u8,
    /// Highest router log id delivered to this process.
    log_cursor: u64,
}

/// Mutable bounded parser-failure state.
#[derive(Debug)]
struct ParseFault {
    /// Substring selecting parser lines to reject.
    substring: String,
    /// Number of matching lines still rejected.
    remaining: usize,
}

/// Everything the handlers share.
#[derive(Debug)]
pub(crate) struct Shared {
    /// Socket-level simulated management outage.
    connection_lost: Arc<AtomicBool>,
    /// Session cookie name, random per server.
    cookie_name: String,
    /// Authentication realm.
    realm: String,
    /// `X-NDM-Product` value.
    product: String,
    /// Known users.
    accounts: Mutex<Vec<Account>>,
    /// Credentials restored with startup configuration on reboot.
    startup_accounts: Mutex<Vec<Account>>,
    /// Idle time after which a session is dropped.
    ttl: Duration,
    /// Time source for session expiry.
    clock: Arc<dyn Clock>,
    /// Sessions by session id.
    sessions: Mutex<BTreeMap<String, Session>>,
    /// The settings tree.
    settings: Mutex<Value>,
    /// Show fixtures keyed by the path below `show/`.
    show: Map<String, Value>,
    /// `show rc` answers keyed by the JSON pointer of the root they replace.
    rc_overrides: Map<String, Value>,
    /// Captured answers replayed instead of the simulation.
    replay: replay::Replay,
    /// Independent running/startup CLI configuration.
    config: Mutex<ConfigState>,
    /// Installed, staged, and committing component state.
    components: Mutex<Components>,
    /// Opt-in migration conditions and connectivity state.
    migration: Mutex<MigrationState>,
    /// Fail-safe timer state.
    fail_safe: Mutex<FailSafe>,
    /// Scheduled reboot timer state.
    scheduled_reboot: Mutex<ScheduledReboot>,
    /// When the last simulated reboot happened, on the server's clock; `None` before one.
    rebooted_at: Mutex<Option<Duration>>,
    /// The state of a restored configuration backup that waits for its commit or reset; `None`
    /// while nothing is restored.
    backup_restored: Mutex<Option<String>>,
    /// Per-instance fault injection controls.
    faults: FaultInjection,
    /// Mutable bounded parser-failure state.
    parse_fault: Mutex<Vec<ParseFault>>,
    /// Mutable bounded read-failure state.
    read_fault: Mutex<Vec<ParseFault>>,
    /// Whether the route-wipe incident is still armed.
    route_wipe_armed: Mutex<bool>,
    /// Whether the port-forward wipe incident is still armed.
    forward_wipe_armed: Mutex<bool>,
    /// Sanitized request metadata in arrival order.
    request_log: Mutex<Vec<RequestRecord>>,
    /// Number of requests logged so far; wakes `wait_for_requests`.
    logged: watch::Sender<usize>,
    /// Number of requests observed by the fault middleware.
    request_count: AtomicU64,
    /// Active and peak HTTP handler overlap.
    inflight: Counter,
    /// Next background process identifier.
    process_id: AtomicU64,
    /// Running background processes by identifier.
    processes: Mutex<BTreeMap<String, Process>>,
    /// Whether background commands answer a process id instead of continuing in the session.
    process_ids: bool,
    /// The background commands sessions continue.
    continued: continuation::Continuations,
    /// Number of background processes stopped through DELETE.
    stopped_processes: AtomicU64,
    /// Injectable router log records by numeric id.
    logs: Mutex<BTreeMap<u64, Value>>,
    /// Number of background log streams started.
    log_streams: AtomicU64,
    /// Opt-in `components check-update` answer.
    firmware_update: Mutex<Option<FirmwareUpdate>>,
    /// Media an `initialize` line named.
    media_init: Mutex<media_init::MediaInit>,
    /// The simulated file system of `ls`, `more`, `mkdir`, `erase` and `copy`.
    files: Mutex<files::Files>,
    /// The simulated Entware installer.
    entware_install: Mutex<Installer>,
    /// Holds requests while a test stalls the router.
    gate: Arc<Gate>,
    /// The catalog `help` answers from: this router's firmware line and model.
    help_catalog: Option<Catalog>,
}

/// Locks `mutex`, recovering the data if a previous holder panicked.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `len` random uppercase ASCII letters.
pub(crate) fn random_upper(len: usize) -> String {
    let mut rng = rand::rng();
    iter::repeat_with(|| char::from(rng.random_range(b'A'..=b'Z')))
        .take(len)
        .collect()
}

/// A body-less response with `status`.
fn empty(status: StatusCode) -> Response {
    status.into_response()
}

impl Shared {
    /// Enables a migration scenario before the router starts serving.
    pub(crate) fn configure_migration(&self, fixture: MigrationFixture) {
        lock(&self.migration).configure(fixture);
    }

    /// Makes `components check-update` report `update`.
    pub(crate) fn configure_firmware_update(&self, update: FirmwareUpdate) {
        *lock(&self.firmware_update) = Some(update);
    }

    /// The configured answer to `components check-update [force]`, if any.
    fn check_update(&self, words: &[&str]) -> Option<Value> {
        matches!(
            words,
            ["components", "check-update"] | ["components", "check-update", "force"]
        )
        .then(|| {
            lock(&self.firmware_update)
                .as_ref()
                .map(FirmwareUpdate::answer)
        })
        .flatten()
    }

    /// Builds the shared state with an empty session table.
    #[expect(
        clippy::too_many_arguments,
        reason = "plain constructor of the shared state"
    )]
    pub(crate) fn new(
        cookie_name: String,
        realm: String,
        product: String,
        accounts: Vec<Account>,
        ttl: Duration,
        clock: Arc<dyn Clock>,
        settings: Value,
        show: Map<String, Value>,
        config: ConfigState,
        faults: FaultInjection,
    ) -> Self {
        let bounded = |matching: &[(String, usize)]| {
            matching
                .iter()
                .map(|(substring, remaining)| ParseFault {
                    substring: substring.clone(),
                    remaining: *remaining,
                })
                .collect::<Vec<_>>()
        };
        let parse_fault = bounded(&faults.fail_parse_matching);
        let read_fault = bounded(&faults.fail_read_matching);
        let route_wipe_armed = faults.route_wipe_on_remove;
        let forward_wipe_armed = faults.forward_wipe_on_remove;
        let install_fault = faults.entware_install;
        let components = Components::new(show.get("version"));
        Self {
            cookie_name,
            connection_lost: Arc::new(AtomicBool::new(false)),
            realm,
            product,
            startup_accounts: Mutex::new(accounts.clone()),
            accounts: Mutex::new(accounts),
            ttl,
            clock,
            sessions: Mutex::new(BTreeMap::new()),
            settings: Mutex::new(settings),
            show,
            rc_overrides: Map::new(),
            replay: replay::Replay::default(),
            config: Mutex::new(config),
            components: Mutex::new(components),
            migration: Mutex::new(MigrationState::default()),
            fail_safe: Mutex::new(FailSafe::on(faults.fail_safe_on)),
            scheduled_reboot: Mutex::new(ScheduledReboot::default()),
            rebooted_at: Mutex::new(None),
            backup_restored: Mutex::new(None),
            faults,
            parse_fault: Mutex::new(parse_fault),
            read_fault: Mutex::new(read_fault),
            route_wipe_armed: Mutex::new(route_wipe_armed),
            forward_wipe_armed: Mutex::new(forward_wipe_armed),
            request_log: Mutex::new(Vec::new()),
            logged: watch::Sender::new(0),
            request_count: AtomicU64::new(0),
            inflight: Counter::default(),
            process_id: AtomicU64::new(1),
            processes: Mutex::new(BTreeMap::new()),
            process_ids: false,
            continued: continuation::Continuations::default(),
            stopped_processes: AtomicU64::new(0),
            logs: Mutex::new(BTreeMap::new()),
            log_streams: AtomicU64::new(0),
            firmware_update: Mutex::new(None),
            media_init: Mutex::default(),
            files: Mutex::default(),
            entware_install: Mutex::new(Installer::new(install_fault)),
            gate: Arc::default(),
            help_catalog: None,
        }
    }

    /// The door a test closes to hold requests.
    pub(crate) fn gate(&self) -> Arc<Gate> {
        Arc::clone(&self.gate)
    }

    /// Shared socket outage flag.
    pub(crate) fn connection_lost(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.connection_lost)
    }

    /// The period of the fail-safe mode; `None` while it is off.
    pub(crate) fn fail_safe_setting(&self) -> Option<u64> {
        lock(&self.fail_safe).setting()
    }

    /// Whether native or scheduled recovery remains armed.
    pub(crate) fn recovery_armed(&self) -> bool {
        lock(&self.fail_safe).setting().is_some() || lock(&self.scheduled_reboot).active()
    }

    /// The session cookie name.
    pub(crate) fn cookie_name(&self) -> &str {
        &self.cookie_name
    }

    /// The authentication realm.
    pub(crate) fn realm(&self) -> &str {
        &self.realm
    }

    /// A snapshot of the settings tree.
    pub(crate) fn settings(&self) -> Value {
        lock(&self.settings).clone()
    }

    /// Number of background-process DELETE requests observed.
    pub(crate) fn stopped_processes(&self) -> u64 {
        self.stopped_processes.load(Ordering::SeqCst)
    }

    /// Number of requests observed by the fault middleware.
    pub(crate) fn request_count(&self) -> u64 {
        self.request_count.load(Ordering::SeqCst)
    }

    /// Peak simultaneous handlers, including time spent in injected latency.
    pub(crate) fn max_concurrent(&self) -> usize {
        self.inflight.maximum()
    }

    /// Returns sanitized request metadata in arrival order.
    pub(crate) fn request_log(&self) -> Vec<RequestRecord> {
        lock(&self.request_log).clone()
    }

    /// Inserts or replaces one injectable router log record.
    pub(crate) fn insert_log(&self, id: u64, record: Value) {
        drop(lock(&self.logs).insert(id, record));
    }

    /// Number of background `show log` streams started.
    pub(crate) fn log_streams(&self) -> u64 {
        self.log_streams.load(Ordering::SeqCst)
    }

    /// Resolves once at least `at_least` logged requests used `method` on `path`.
    // cancel-safe: only observes the request log.
    pub(crate) async fn wait_for_requests(&self, method: &str, path: &str, at_least: usize) {
        let matching = || {
            lock(&self.request_log)
                .iter()
                .filter(|record| record.method.as_str() == method && record.path == path)
                .count()
        };
        let mut logged = self.logged.subscribe();
        drop(logged.wait_for(|_total| matching() >= at_least).await);
    }

    /// The session id carried in this server's cookie, if any.
    fn session_id(&self, headers: &HeaderMap) -> Option<String> {
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|line| line.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .find(|&(name, _)| name == self.cookie_name)
            .map(|(_, id)| id.to_owned())
    }

    /// Whether a session last seen at `last_seen` has outlived the TTL.
    fn expired(&self, last_seen: Duration) -> bool {
        self.clock.now().saturating_sub(last_seen) > self.ttl
    }

    /// The login of the valid authenticated session in `headers`, refreshing it.
    fn authorize(&self, headers: &HeaderMap) -> Option<String> {
        self.expire_reboots();
        if self.factory_fresh() {
            return Some("admin".to_owned());
        }
        let id = self.session_id(headers)?;
        let mut sessions = lock(&self.sessions);
        let session = sessions.get_mut(&id)?;
        if self.expired(session.last_seen) {
            drop(sessions.remove(&id));
            return None;
        }
        let login = session.login.clone();
        if login.is_some() {
            session.last_seen = self.clock.now();
        }
        drop(sessions);
        login
    }

    /// The 401 answer that opens a new ndw2 session.
    fn challenge(&self) -> Response {
        let id = random_upper(16);
        let challenge = random_upper(32);
        {
            let mut sessions = lock(&self.sessions);
            sessions.retain(|_, session| !self.expired(session.last_seen));
            drop(sessions.insert(
                id.clone(),
                Session {
                    challenge: challenge.clone(),
                    login: None,
                    last_seen: self.clock.now(),
                },
            ));
        }
        let authenticate = format!(
            "x-ndw2-interactive realm=\"{}\" challenge=\"{challenge}\" session_id=\"{id}\" session_cookie=\"{}\"",
            self.realm, self.cookie_name
        );
        let cookie = format!(
            "{}={id}; Path=/; SameSite=Strict; Max-Age={}",
            self.cookie_name,
            self.ttl.as_secs()
        );
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::SET_COOKIE, cookie)
            .header("x-ndm-product", self.product.as_str())
            .header(header::WWW_AUTHENTICATE, authenticate)
            .header("x-ndm-realm", self.realm.as_str())
            .header("x-ndm-challenge", challenge)
            .body(Body::empty())
            .unwrap_or_else(|_| empty(StatusCode::INTERNAL_SERVER_ERROR))
    }

    /// Checks a `POST /auth` body against the session's challenge.
    fn login(&self, headers: &HeaderMap, body: &Value) -> bool {
        let Some(id) = self.session_id(headers) else {
            return false;
        };
        let (Some(login), Some(password)) = (
            body.get("login").and_then(Value::as_str),
            body.get("password").and_then(Value::as_str),
        ) else {
            return false;
        };
        let accounts = lock(&self.accounts);
        let Some(account) = accounts.iter().find(|account| account.login == login) else {
            return false;
        };
        let mut sessions = lock(&self.sessions);
        let Some(session) = sessions.get_mut(&id) else {
            return false;
        };
        if self.expired(session.last_seen) {
            drop(sessions.remove(&id));
            return false;
        }
        let accepted = ndw2::response_from_ha1(&session.challenge, &account.ha1) == password;
        if accepted {
            session.login = Some(account.login.clone());
            session.last_seen = self.clock.now();
        }
        drop(sessions);
        drop(accounts);
        accepted
    }

    /// Ends the session in `headers` and the background commands it continues.
    fn logout(&self, headers: &HeaderMap) {
        if let Some(id) = self.session_id(headers) {
            drop(lock(&self.sessions).remove(&id));
            for running in self.continued.end(&id) {
                if let continuation::Running::Process {
                    id: process,
                    lines: _,
                } = running
                {
                    let _: Option<Process> = lock(&self.processes).remove(&process);
                }
            }
        }
    }

    /// Restores startup and invalidates every session when a reboot timer expires.
    fn expire_reboots(&self) {
        let now = self.clock.now();
        let fail_safe_expired = lock(&self.fail_safe).take_expired(now);
        let scheduled_expired = lock(&self.scheduled_reboot).take_expired(now);
        if fail_safe_expired || scheduled_expired {
            self.reboot();
        }
    }

    /// Returns whether component commit currently makes the router unreachable;
    /// `version_probe` tells whether the request reads `show version`.
    fn components_unavailable(&self, version_probe: bool) -> bool {
        lock(&self.components).unavailable(self.clock.now(), version_probe)
    }

    /// Simulates a reboot by loading startup and dropping all sessions.
    fn reboot(&self) {
        let restored_accounts = lock(&self.startup_accounts).clone();
        *lock(&self.accounts) = restored_accounts;
        lock(&self.migration).reboot();
        lock(&self.config).reboot();
        lock(&self.fail_safe).reboot();
        lock(&self.scheduled_reboot).disarm();
        lock(&self.sessions).clear();
        *lock(&self.rebooted_at) = Some(self.clock.now());
    }

    /// Plants a restored configuration backup in `state`, as test setup.
    pub(crate) fn restore_backup(&self, state: &str) {
        *lock(&self.backup_restored) = Some(state.to_owned());
    }

    /// Plants the file `path` holding `text`, with its directories, as test setup.
    pub(crate) fn plant_file(&self, path: &str, text: &str) {
        lock(&self.files).plant(path, text);
    }

    /// The text of the file `path`, none when it is not a file.
    pub(crate) fn file_text(&self, path: &str) -> Option<String> {
        lock(&self.files).text(path)
    }

    /// Whether the simulated file system holds a file or a directory `path`.
    pub(crate) fn file_listed(&self, path: &str) -> bool {
        lock(&self.files).holds(path)
    }

    /// Answers the file manager reads `ls` and `more`; none for another path.
    fn file_read(&self, path: &str, body: &Value) -> Option<Value> {
        let argument = |name: &str| body.get(name).and_then(Value::as_str).unwrap_or_default();
        let files = lock(&self.files);
        match path.trim_end_matches('/') {
            "ls" => Some(files.list(argument("directory"))),
            "more" => Some(files.view(argument("filename"))),
            _ => None,
        }
    }

    /// Applies a full-path CLI parser command.
    fn parse_command(&self, line: &str) -> Value {
        if let Some(response) = parse_command::intercept(self, line) {
            return response;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        if let Some(answer) = self.check_update(&words) {
            return answer;
        }
        match words.as_slice() {
            ["system", "configuration", "save"] => {
                let saved_accounts = lock(&self.accounts).clone();
                *lock(&self.startup_accounts) = saved_accounts;
                lock(&self.config).save();
                tree::status("message", "saved.")
            }
            ["system", "reboot"] => {
                self.reboot();
                tree::status("message", "rebooting.")
            }
            ["system", "reboot", seconds] => match seconds.parse::<u64>() {
                Ok(value) if lock(&self.scheduled_reboot).arm(self.clock.now(), value) => {
                    tree::status("message", "reboot scheduled.")
                }
                Ok(_) | Err(_) => tree::status("error", "invalid reboot timeout."),
            },
            ["no", "system", "reboot"] => {
                lock(&self.scheduled_reboot).disarm();
                tree::status("message", "scheduled reboot cancelled.")
            }
            ["components", "install", name] => {
                lock(&self.components).install(name);
                tree::status("message", "component staged.")
            }
            ["components", "remove", name] => {
                lock(&self.components).remove(name);
                tree::status("message", "component staged.")
            }
            ["components", "commit"] => {
                self.reboot();
                lock(&self.components).commit(
                    self.clock.now(),
                    (
                        self.faults.components_commit_answers,
                        self.faults.components_restart,
                    ),
                );
                tree::status("message", "components committed; rebooting.")
            }
            ["interface", "Bridge0", "down"] if self.faults.refuse_management_bridge_down => {
                tree::status("error", "management bridge cannot be disabled.")
            }
            ["system", "configuration", "fail-safe", ..]
            | ["no", "system", "configuration", "fail-safe", "timer"] => {
                self.fail_safe_command(&words, line)
            }
            ["ndns", "get-update", ..] => self.issue_transfer_code(),
            ["nvox", "call-history", "clear"] => tree::status("message", "call history cleared."),
            _ => {
                if self.silent_noop("parse") {
                    return tree::status("message", "saved.");
                }
                let result = lock(&self.config).apply(line);
                self.update_password(line, &result);
                if kcc_rci::RciResponse::from_value(result.clone()).is_ok() {
                    lock(&self.migration).applied(line);
                }
                result
            }
        }
    }

    /// Answers the `system configuration fail-safe` commands.
    fn fail_safe_command(&self, words: &[&str], line: &str) -> Value {
        match words {
            [
                "system",
                "configuration",
                "fail-safe",
                "timer",
                "reboot",
                seconds,
            ] => {
                let armed = seconds.parse::<u64>().ok().and_then(|value| {
                    if self.faults.fail_safe_ignored.arm() {
                        Some(Armed::Enabled)
                    } else {
                        lock(&self.fail_safe).arm(self.clock.now(), value)
                    }
                });
                match armed {
                    Some(Armed::Enabled) => tree::status(
                        "message",
                        &format!("Enabled a {seconds}-second fail-safe \"reboot\" timer."),
                    ),
                    Some(Armed::Bumped) => {
                        tree::status("message", &format!("Bumped up to {seconds} seconds."))
                    }
                    None => tree::status("error", "invalid fail-safe timeout."),
                }
            }
            ["system", "configuration", "fail-safe", "keep-alive"] => {
                if lock(&self.fail_safe).keep_alive(self.clock.now()) {
                    tree::status("message", "fail-safe timer restarted.")
                } else {
                    tree::status("error", "fail-safe is not active.")
                }
            }
            ["system", "configuration", "fail-safe", "commit"] => {
                if !lock(&self.fail_safe).commit() {
                    return tree::status("error", "fail-safe commit is blocked.");
                }
                let saved_accounts = lock(&self.accounts).clone();
                *lock(&self.startup_accounts) = saved_accounts;
                lock(&self.config).save();
                tree::status("message", "committed.")
            }
            ["system", "configuration", "fail-safe", "rollback"] => {
                lock(&self.fail_safe).rolled_back();
                self.reboot();
                tree::status("message", "rolling back.")
            }
            ["no", "system", "configuration", "fail-safe", "timer"] => self.disarm_fail_safe(),
            _ => unknown(line),
        }
    }

    /// Answers `ndns get-update`: the issued transfer code in a message, as hexadecimal text
    /// (an assumed answer).
    fn issue_transfer_code(&self) -> Value {
        let code = self
            .faults
            .transfer_code
            .clone()
            .unwrap_or_else(|| "00112233445566778899aabbccddeeff".to_owned());
        tree::status("message", &format!("transfer code: {code}"))
    }

    /// Answers `no system configuration fail-safe timer`: the timer is disarmed unless the
    /// simulator is told to acknowledge the command without carrying it out.
    fn disarm_fail_safe(&self) -> Value {
        if !self.faults.fail_safe_ignored.disarm() {
            lock(&self.fail_safe).disarm();
        }
        tree::status("message", "fail-safe disabled.")
    }

    /// An explicitly empty admin credential models passwordless initial setup.
    fn factory_fresh(&self) -> bool {
        let empty_hash = ndw2::ha1("admin", &self.realm, "");
        lock(&self.accounts)
            .iter()
            .any(|account| account.login == "admin" && account.ha1 == empty_hash)
    }

    /// Mirrors a successfully parsed password into the authentication store: a `plain`
    /// password is hashed with the realm, an `md5` one is the stored hash itself.
    fn update_password(&self, line: &str, result: &Value) {
        use kcc_config::config_text::{Token, flatten, parse};
        use kcc_rci::RciResponse;

        if RciResponse::from_value(result.clone()).is_err() {
            return;
        }
        let Ok(ast) = parse(line) else { return };
        for command in flatten(&ast) {
            if let [
                Token::Word(user),
                Token::Word(login),
                Token::Word(password),
                Token::Word(kind),
                Token::Word(secret),
            ] = command.tokens.as_slice()
                && user == "user"
                && password == "password"
            {
                let ha1 = match kind.as_str() {
                    "plain" => ndw2::ha1(login, &self.realm, secret),
                    "md5" => Zeroizing::new(secret.to_ascii_lowercase()),
                    _ => continue,
                };
                let mut accounts = lock(&self.accounts);
                let changed = if let Some(account) =
                    accounts.iter_mut().find(|account| account.login == *login)
                {
                    account.ha1 = ha1;
                    true
                } else {
                    false
                };
                drop(accounts);
                if changed {
                    lock(&self.sessions).clear();
                }
            }
        }
    }

    /// Consumes one matching bounded parser failure.
    fn reject_parse(&self, line: &str) -> bool {
        consume_fault(&self.parse_fault, line)
    }

    /// Consumes one matching bounded read failure.
    fn reject_read(&self, read: &str) -> bool {
        consume_fault(&self.read_fault, read)
    }

    /// Consumes the one-shot route-wipe incident fault.
    fn take_route_wipe(&self) -> bool {
        let mut armed = lock(&self.route_wipe_armed);
        let active = *armed;
        *armed = false;
        active
    }

    /// Consumes the route-wipe fault only for a single-route removal.
    fn take_route_wipe_for(&self, line: &str) -> bool {
        (line.starts_with("no ip route ") || line.starts_with("no ipv6 route "))
            && self.take_route_wipe()
    }

    /// Applies the simulated broad clear for one route family.
    fn wipe_routes(&self, line: &str) -> Option<Value> {
        if !self.take_route_wipe_for(line) {
            return None;
        }
        let family = if line.starts_with("no ip route ") {
            &["ip", "route"][..]
        } else {
            &["ipv6", "route"][..]
        };
        lock(&self.config).clear_static_routes(family);
        Some(tree::status("message", "cleared all routes."))
    }

    /// Applies the simulated broad clear of every port forward when one is removed.
    fn wipe_forwards(&self, line: &str) -> Option<Value> {
        if !line.starts_with("no ip static ") {
            return None;
        }
        let mut armed = lock(&self.forward_wipe_armed);
        if !*armed {
            return None;
        }
        *armed = false;
        drop(armed);
        lock(&self.config).clear_static_routes(&["ip", "static"]);
        Some(tree::status("message", "cleared all rules."))
    }

    /// Returns generated configuration text for one store.
    pub(crate) fn config_text(&self, startup: bool) -> String {
        let config = lock(&self.config);
        if startup {
            config.startup_text()
        } else {
            config.running_text()
        }
    }

    /// Returns dynamic `show last-change` state.
    fn last_change(&self) -> Value {
        self.expire_reboots();
        let now = self.clock.now();
        let fail_safe = *lock(&self.fail_safe);
        let mut answer =
            lock(&self.config).last_change(&fail_safe.as_json(now, &self.faults.fail_safe_shape));
        if lock(&self.migration).omits_fail_safe()
            && let Some(object) = answer.as_object_mut()
        {
            drop(object.remove("fail-safe"));
        }
        answer
    }

    /// Parses an uploaded startup configuration.
    fn upload(&self, text: &str) -> bool {
        lock(&self.config).upload(text).is_ok()
    }

    /// Whether writes to an RCI path should acknowledge without mutation.
    fn silent_noop(&self, path: &str) -> bool {
        self.faults.silent_noop_paths.contains(path)
    }

    /// Starts a simulated background process of `kind`: the process-id answer, or with
    /// session continuation the first output chunk.
    fn start_process(&self, kind: ProcessKind, path: &str, session: Option<String>) -> Value {
        let id = self.process_id.fetch_add(1, Ordering::SeqCst).to_string();
        if kind == ProcessKind::Log {
            let _: u64 = self.log_streams.fetch_add(1, Ordering::SeqCst);
        }
        let _: Option<Process> = lock(&self.processes).insert(
            id.clone(),
            Process {
                kind,
                remaining: 3,
                log_cursor: 0,
            },
        );
        if self.process_ids {
            return serde_json::json!({"process":{"id":id,"status":"running","kind":kind.name()}});
        }
        let first = if kind == ProcessKind::Log {
            self.poll_process(kind, &id).unwrap_or(Value::Null)
        } else {
            continuation::message_chunk(kind.name(), 1, 1, false)
        };
        let running = continuation::Running::Process { id, lines: 1 };
        if let Some(owner) = session
            && let Some(continuation::Running::Process {
                id: restarted,
                lines: _,
            }) = self.continued.bind(owner, path, running)
        {
            let _: Option<Process> = lock(&self.processes).remove(&restarted);
        }
        first
    }

    /// Starts `components list` continued in `session`: one empty continued chunk.
    fn start_components(&self, session: Option<String>) -> Value {
        if let Some(id) = session {
            drop(self.continued.bind(
                id,
                continuation::COMPONENTS,
                continuation::Running::Components,
            ));
        }
        serde_json::json!({"continued": true})
    }

    /// The next chunk of the command `session` continues at `path`; `None` when it
    /// continues none there.
    fn continue_command(&self, resource: &str, session_id: Option<&str>) -> Option<Value> {
        let session = session_id?;
        let path = resource.trim_end_matches('/');
        match self.continued.get(session, path)? {
            continuation::Running::Components => {
                self.continued.finish(session, path);
                Some(self.components_list())
            }
            continuation::Running::Process { id, lines } => {
                let kind = ProcessKind::from_path(path)?;
                let polled = self.poll_process(kind, &id)?;
                if kind == ProcessKind::Log {
                    return Some(polled);
                }
                let next = lines.saturating_add(1);
                if polled.get("reply").is_some() {
                    self.continued.finish(session, path);
                    return Some(continuation::message_chunk(kind.name(), next, 2, true));
                }
                drop(self.continued.bind(
                    session.to_owned(),
                    path,
                    continuation::Running::Process { id, lines: next },
                ));
                Some(continuation::message_chunk(kind.name(), next, 1, false))
            }
        }
    }

    /// Polls one simulated background process at its matching resource path.
    fn poll_process(&self, kind: ProcessKind, id: &str) -> Option<Value> {
        let mut processes = lock(&self.processes);
        let process = processes.get_mut(id)?;
        if process.kind != kind {
            return None;
        }
        if kind == ProcessKind::Log {
            let logs = lock(&self.logs);
            let records: Map<String, Value> = logs
                .range(process.log_cursor.saturating_add(1)..)
                .map(|(&log_id, record)| (log_id.to_string(), record.clone()))
                .collect();
            if let Some((&last, _)) = logs.last_key_value() {
                process.log_cursor = last;
            }
            drop(logs);
            drop(processes);
            return Some(serde_json::json!({"continued":true,"log":records}));
        }
        if process.remaining == 0 {
            let _: Option<Process> = processes.remove(id);
            drop(processes);
            return Some(serde_json::json!({
                "process":{"id":id,"status":"done","kind":kind.name()},
                "reply":kind.reply()
            }));
        }
        process.remaining = process.remaining.saturating_sub(1);
        drop(processes);
        Some(serde_json::json!({
            "process":{"id":id,"status":"running","kind":kind.name()},
            "continued":true
        }))
    }

    /// Stops one simulated background process at its matching resource path.
    fn stop_process(&self, kind: ProcessKind, id: &str) -> bool {
        let mut processes = lock(&self.processes);
        let matches_kind = processes
            .get(id)
            .is_some_and(|process| process.kind == kind);
        let removed = matches_kind && processes.remove(id).is_some();
        drop(processes);
        if removed {
            let _: u64 = self.stopped_processes.fetch_add(1, Ordering::SeqCst);
        }
        removed
    }

    /// The `components list` answer: the `components/list` show fixture, else the
    /// simulated list.
    fn components_list(&self) -> Value {
        self.show
            .get(continuation::COMPONENTS)
            .cloned()
            .unwrap_or_else(|| lock(&self.components).list())
    }

    /// Answers one show request below `show/`, or `None` when no fixture exists.
    ///
    /// `show components list` and `show components pending` are not found, as on the
    /// captured router.
    fn show(&self, path: &str, selector: Option<Selector<'_>>) -> Option<Value> {
        if matches!(
            path.trim_end_matches('/'),
            "components/list" | "components/pending"
        ) {
            return None;
        }
        if let Some(replayed) = self.replay.verbatim() {
            return replayed
                .get(path.trim_end_matches('/'))
                .and_then(|found| tree::select_show(found, selector));
        }
        let migration_answer = lock(&self.migration).show(path);
        if let Some(answer) = migration_answer {
            return Some(answer);
        }
        let normalized_path = path.trim_end_matches('/');
        let component_answer = match normalized_path {
            "internet/status" => Some(serde_json::json!({"internet":true})),
            "version" => self
                .show
                .get("version")
                .map(|fixture| lock(&self.components).version(fixture)),
            _ => None,
        };
        if let Some(answer) = component_answer {
            return tree::select_show(&answer, selector);
        }
        let fixture = self.show.get(normalized_path);
        let mut answer = lock(&self.config)
            .show(normalized_path, fixture)
            .or_else(|| fixture.cloned())?;
        if normalized_path == "interface" {
            lock(&self.migration).overlay_interfaces(&mut answer);
        }
        if normalized_path == "system" {
            self.overlay_uptime(&mut answer);
        }
        if normalized_path == "system/backup/status"
            && let (Some(state), Some(fields)) =
                (lock(&self.backup_restored).clone(), answer.as_object_mut())
        {
            drop(fields.insert("state".to_owned(), Value::String(state)));
        }
        if normalized_path == "media" {
            lock(&self.media_init).read(&mut answer);
        }
        tree::select_show(&answer, selector)
    }

    /// Replaces `show system`'s uptime with the seconds since the last simulated reboot,
    /// once one happened.
    fn overlay_uptime(&self, answer: &mut Value) {
        let Some(at) = *lock(&self.rebooted_at) else {
            return;
        };
        let uptime = self.clock.now().saturating_sub(at).as_secs();
        if let Some(system) = answer.as_object_mut() {
            drop(system.insert("uptime".to_owned(), Value::String(uptime.to_string())));
        }
    }

    /// Whether `show media` lists the medium `name`.
    fn media_listed(&self, name: &str) -> bool {
        self.show
            .get("media")
            .is_some_and(|media| media_init::listed(media, name))
    }

    /// Applies the configuration line `line` without a request; whether it was accepted.
    pub(crate) fn configure(&self, line: &str) -> bool {
        let words: Vec<&str> = line.split_whitespace().collect();
        let applied = lock(&self.files)
            .apply(&words)
            .unwrap_or_else(|| lock(&self.config).apply(line));
        kcc_rci::RciResponse::from_value(applied).is_ok()
    }

    /// Checks one name against the profile's interface list.
    fn interface_exists(&self, name: &str) -> bool {
        self.show
            .get("interface")
            .and_then(Value::as_object)
            .is_some_and(|interfaces| interfaces.contains_key(name))
            || lock(&self.config).has_interface(name)
    }

    /// Replaces each overridden root that the `show rc` request tree `request` reaches.
    fn override_rc(&self, request: &Value, answer: &mut Value) {
        for (pointer, value) in &self.rc_overrides {
            if request.pointer(pointer).is_none() {
                continue;
            }
            let mut node = &mut *answer;
            for segment in segments(pointer) {
                if !node.is_object() {
                    *node = Value::Object(Map::new());
                }
                let Some(object) = node.as_object_mut() else {
                    return;
                };
                node = object.entry(segment).or_insert(Value::Null);
            }
            *node = value.clone();
        }
    }

    /// Answers `help` from `catalog`, the command tree of this router's firmware line.
    pub(crate) fn with_help_catalog(mut self, catalog: Option<Catalog>) -> Self {
        self.help_catalog = catalog;
        self
    }

    /// Sets the `show rc` answers that replace whole roots, keyed by JSON pointer.
    pub(crate) fn with_rc_overrides(mut self, overrides: Map<String, Value>) -> Self {
        self.rc_overrides = overrides;
        self
    }

    /// Makes background commands answer a process id instead of continuing in the session.
    pub(crate) const fn with_process_ids(mut self, enabled: bool) -> Self {
        self.process_ids = enabled;
        self
    }

    /// Replays the answers of `continued` exchanges by resource path; with `verbatim` (the
    /// `show` fixtures by path) `show` and `show rc` answer only from those fixtures and the
    /// `show rc` roots set before.
    pub(crate) fn with_replay(
        mut self,
        continued: BTreeMap<String, Vec<Value>>,
        verbatim: Option<Map<String, Value>>,
    ) -> Self {
        self.replay = replay::Replay::new(continued, verbatim, &self.rc_overrides);
        self
    }

    /// The `show rc` answer to `request`; `None` when the router fails the request with
    /// HTTP 500 (two or more sub-keys under a node the running configuration lacks).
    fn rc_answer(&self, settings: &Value, request: &Value) -> Option<Value> {
        if names_no_member(request) {
            return Some(Value::Object(Map::new()));
        }
        if let Some(mut replayed) = self.replay.rc(request) {
            list_filter_profiles_when_asked(request, &mut replayed);
            return rc_absent::answer(request, replayed, false);
        }
        let fixture = tree::read_through(settings, request);
        let projected = lock(&self.config).projection(false);
        let dynamic = tree::read_through(&projected, request);
        let mut merged = merge_json(fixture, dynamic);
        self.override_rc(request, &mut merged);
        for (pointer, value) in &self.faults.rc_overrides {
            set_pointer(&mut merged, pointer, value.clone());
        }
        list_filter_profiles_when_asked(request, &mut merged);
        rc_absent::answer(request, merged, true)
    }

    /// Whether a `show rc` request in the root POST `body` (one item or a batch) fails
    /// with HTTP 500.
    fn rc_fails(&self, body: &Value) -> bool {
        let settings = lock(&self.settings);
        let items = body
            .as_array()
            .map_or_else(|| vec![body], |items| items.iter().collect());
        items
            .into_iter()
            .filter_map(|item| item.pointer("/show/rc"))
            .any(|request| self.rc_answer(&settings, request).is_none())
    }

    /// Answers the value of a `{"show": ..}` member of a root POST.
    fn show_member(&self, settings: &Value, request: &Value) -> Value {
        let mut answer = Map::new();
        for (key, sub) in request.as_object().into_iter().flatten() {
            if key == "rc" {
                let found = self.rc_answer(settings, sub);
                drop(answer.insert(key.clone(), found.unwrap_or_default()));
                continue;
            }
            if key == "sc" {
                if names_no_member(sub) {
                    drop(answer.insert(key.clone(), Value::Object(Map::new())));
                    continue;
                }
                let fixture = tree::read_through(settings, sub);
                let projected = lock(&self.config).projection(true);
                let dynamic = tree::read_through(&projected, sub);
                drop(answer.insert(key.clone(), merge_json(fixture, dynamic)));
                continue;
            }
            let mut segments = vec![key.as_str()];
            let mut params = sub;
            while let Some((next, deeper)) = params
                .as_object()
                .filter(|map| map.len() == 1)
                .and_then(|map| map.iter().next())
                .filter(|&(_, value)| value.is_object())
            {
                segments.push(next.as_str());
                params = deeper;
            }
            let pairs = params.as_object().map_or_default(tree::string_pairs);
            if let Some(found) = self.show(&segments.join("/"), tree::selector(&pairs)) {
                let nested = segments.iter().skip(1).rev().fold(found, |inner, segment| {
                    let mut map = Map::new();
                    drop(map.insert((*segment).to_owned(), inner));
                    Value::Object(map)
                });
                drop(answer.insert(key.clone(), nested));
            }
        }
        Value::Object(answer)
    }

    /// Answers one `help` item, `lines` being its value: one prefix or a list of prefixes.
    ///
    /// The faults choose the source: a router without the command (an error status), the
    /// synthetic tree a test asked for, or, by default, the catalog of this router's firmware
    /// line and model.
    fn answer_help(&self, lines: &Value) -> Value {
        let prefixes = lines
            .as_array()
            .map_or_else(|| slice::from_ref(lines), Vec::as_slice);
        match self.faults.help_source {
            HelpSource::Unknown => help_catalog::unknown_command(),
            HelpSource::Tree => help::answer(prefixes),
            HelpSource::Catalog => self
                .help_catalog
                .as_ref()
                .map_or_else(help_catalog::unknown_command, |catalog| {
                    help_catalog::answer(catalog, &self.faults.help_answers, prefixes)
                }),
        }
    }

    /// Applies one POST body element at `pointer`.
    fn post_one(&self, settings: &mut Value, pointer: &str, body: &Value) -> Value {
        if pointer.is_empty()
            && let Some(lines) = body.get("help")
        {
            return self.answer_help(lines);
        }
        if pointer.is_empty()
            && body.pointer("/put/filename").and_then(Value::as_str) == Some("flash:startup-config")
        {
            return serde_json::json!({"put":{"port":"1"}});
        }
        if pointer.is_empty()
            && let Some(line) = body.get("parse").and_then(Value::as_str)
        {
            if let Some((command, apply)) = &self.faults.disconnect_parse
                && line.contains(command)
            {
                let result = if *apply {
                    self.parse_command(line)
                } else {
                    Value::Null
                };
                self.connection_lost.store(true, Ordering::SeqCst);
                return result;
            }
            return self.parse_command(line);
        }
        if pointer.is_empty()
            && let Some(fields) = body.as_object()
            && fields.contains_key("show")
        {
            let mut rest = fields.clone();
            let show_request = rest.remove("show").unwrap_or(Value::Null);
            let shown = self.show_member(settings, &show_request);
            let mut answer = match tree::apply(settings, &Value::Object(rest), pointer) {
                Value::Object(map) => map,
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::String(_)
                | Value::Array(_) => Map::new(),
            };
            if shown.as_object().is_some_and(|map| !map.is_empty()) {
                drop(answer.insert("show".to_owned(), shown));
            }
            return Value::Object(answer);
        }
        let Some(node) = settings.pointer_mut(pointer) else {
            return Value::Object(Map::new());
        };
        if body.get("no") == Some(&Value::Bool(true)) && !node.is_array() {
            return if tree::remove(settings, pointer) {
                tree::status("message", "removed.")
            } else {
                Value::Object(Map::new())
            };
        }
        tree::apply(node, body, pointer)
    }

    /// Applies a POST body (object or array) at `pointer`.
    fn post(&self, pointer: &str, body: &Value) -> Value {
        let mut settings = lock(&self.settings);
        match body.as_array() {
            Some(items) => Value::Array(
                items
                    .iter()
                    .map(|item| {
                        if pointer.is_empty()
                            && self
                                .faults
                                .refuse_batch_pointer
                                .as_ref()
                                .is_some_and(|rejected| item.pointer(rejected).is_some())
                        {
                            tree::status("error", "injected batch refusal.")
                        } else {
                            self.post_one(&mut settings, pointer, item)
                        }
                    })
                    .collect(),
            ),
            None => self.post_one(&mut settings, pointer, body),
        }
    }

    /// Applies a system RCI write to every mutable simulator projection.
    fn apply_system_setting(&self, path: &str, body: &Value) -> Option<Value> {
        use kcc_config::quoting::quote_cli_word;
        use secrecy::ExposeSecret as _;

        let (line, settings_body) = match path {
            "ntp" | "ntp/master" | "ntp/sync-period" => {
                use crate::ntp;
                let line = ntp::command(path, body)?;
                return Some(lock(&self.config).apply(&line));
            }
            "system" => {
                if let Some(hostname) = body.get("hostname").and_then(Value::as_str) {
                    let quoted = quote_cli_word(hostname).ok()?;
                    (
                        format!("system hostname {}", quoted.expose_secret()),
                        serde_json::json!({"name":hostname}),
                    )
                } else {
                    let description = body.get("description").and_then(Value::as_str)?;
                    let quoted = quote_cli_word(description).ok()?;
                    (
                        format!("system description {}", quoted.expose_secret()),
                        serde_json::json!({"description":description}),
                    )
                }
            }
            "system/country" => {
                let country = body.get("country").and_then(Value::as_str)?;
                let quoted = quote_cli_word(country).ok()?;
                (
                    format!("system country {}", quoted.expose_secret()),
                    serde_json::json!({}),
                )
            }
            "system/clock/timezone" => {
                let locality = body.get("locality").and_then(Value::as_str)?;
                let quoted = quote_cli_word(locality).ok()?;
                (
                    format!("system clock timezone {}", quoted.expose_secret()),
                    serde_json::json!({}),
                )
            }
            _ => return None,
        };
        let result = lock(&self.config).apply(&line);
        if kcc_rci::RciResponse::from_value(result.clone()).is_ok()
            && let Some(system) = lock(&self.settings).pointer_mut("/system")
        {
            drop(tree::apply(system, &settings_body, "/system"));
        }
        Some(result)
    }
}

/// Recursively overlays dynamic configuration fields onto settings-tree fields.
fn merge_json(mut fixture: Value, dynamic: Value) -> Value {
    match (&mut fixture, dynamic) {
        (Value::Object(target), Value::Object(source)) => {
            for (key, value) in source {
                let merged = match target.remove(&key) {
                    Some(old) => merge_json(old, value),
                    None => value,
                };
                drop(target.insert(key, merged));
            }
            fixture
        }
        (_, replacement) => replacement,
    }
}

/// Sets `value` at JSON `pointer` of `root`, creating the missing parent objects.
fn set_pointer(root: &mut Value, pointer: &str, value: Value) {
    let mut node = root;
    for segment in pointer.split('/').filter(|segment| !segment.is_empty()) {
        if !node.is_object() {
            *node = Value::Object(Map::new());
        }
        let Value::Object(map) = node else {
            return;
        };
        node = map.entry(segment.to_owned()).or_insert(Value::Null);
    }
    *node = value;
}

/// Whether a `show rc` / `show sc` request names no member: `KeeneticOS` 5.2.2 answers it
/// with an empty object, not with the whole configuration.
fn names_no_member(request: &Value) -> bool {
    request.as_object().is_some_and(Map::is_empty)
}

/// Lists the custom DNS filter profiles only to the request that names their node.
///
/// `dns-proxy filter profile` answers the list, `{}` when there is none, and a request for a
/// parent of it answers without it (the simulator's strict reading: kcc must ask the node the
/// router's web page asks).
fn list_filter_profiles_when_asked(request: &Value, answer: &mut Value) {
    const LIST: &str = "/dns-proxy/filter/profile";
    if request.get("dns-proxy").is_none()
        || answer.get("dns-proxy").is_some_and(rc_absent::is_refusal)
    {
        return;
    }
    if request.pointer(LIST).is_some() {
        if answer.pointer(LIST).is_none() {
            set_pointer(answer, LIST, Value::Object(Map::new()));
        }
    } else if let Some(filter) = answer
        .pointer_mut("/dns-proxy/filter")
        .and_then(Value::as_object_mut)
    {
        drop(filter.remove("profile"));
    } else {
        // no filter node: nothing lists a profile
    }
}

/// Splits an RCI path into its non-empty segments.
fn segments(path: &str) -> Vec<&str> {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .collect()
}

/// Parses a request body as JSON; `None` when it is not JSON.
fn parse_body(body: &Bytes) -> Option<Value> {
    serde_json::from_slice(body).ok()
}

/// Sets the OWASP headers on every response.
// cancel-safe: no await point.
async fn security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for (name, value) in SECURITY_HEADERS {
        drop(headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        ));
    }
    response
}

/// Rejects every request without a valid, authenticated session with 401.
// cancel-safe: the only await is the inner handler, which holds no lock across it.
async fn require_session(
    State(shared): State<Arc<Shared>>,
    mut request: Request,
    next: Next,
) -> Response {
    match shared.authorize(request.headers()) {
        Some(login) => {
            drop(request.extensions_mut().insert(Login(login)));
            next.run(request).await
        }
        None => empty(StatusCode::UNAUTHORIZED),
    }
}

/// Applies per-instance latency, HTTP failure, and session-drop faults.
// cancel-safe: sleeping is cancel-safe and no lock is held across the inner handler.
async fn inject_faults(
    State(shared): State<Arc<Shared>>,
    mut request: Request,
    next: Next,
) -> Response {
    let record = request_log::push(&shared, &request);
    let _previous: Option<request_log::RecordIndex> = request.extensions_mut().insert(record);
    if let Some(fault) = connection_fault::wire_fault(&shared.faults, request.uri().path()) {
        return connection_fault::answer(fault, request).await;
    }
    shared.gate.pass().await;
    let _inflight = shared.inflight.enter();
    shared.expire_reboots();
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !lock(&shared.migration).available(host, shared.clock.now()) {
        return empty(StatusCode::SERVICE_UNAVAILABLE);
    }
    if shared.components_unavailable(request.uri().path() == "/rci/show/version") {
        return empty(StatusCode::SERVICE_UNAVAILABLE);
    }
    if !shared.faults.latency.is_zero() {
        sleep(shared.faults.latency).await;
    }
    let count = shared
        .request_count
        .fetch_add(1, Ordering::SeqCst)
        .saturating_add(1);
    if shared
        .faults
        .fail_after_requests
        .is_some_and(|limit| count > limit)
    {
        return empty(StatusCode::INTERNAL_SERVER_ERROR);
    }
    if shared
        .faults
        .session_drop_after_requests
        .is_some_and(|limit| count > limit)
    {
        lock(&shared.sessions).clear();
    }
    next.run(request).await
}

/// `GET /auth`: 200 for a valid session, else a fresh ndw2 challenge.
// cancel-safe: no await point.
async fn auth_get(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    if shared.authorize(&headers).is_some() {
        Json(Value::Object(Map::new())).into_response()
    } else {
        shared.challenge()
    }
}

/// `POST /auth`: checks the ndw2 response.
// cancel-safe: no await point.
async fn auth_post(State(shared): State<Arc<Shared>>, headers: HeaderMap, body: Bytes) -> Response {
    let accepted =
        serde_json::from_slice::<Value>(&body).is_ok_and(|parsed| shared.login(&headers, &parsed));
    if accepted {
        Json(Value::Object(Map::new())).into_response()
    } else {
        empty(StatusCode::UNAUTHORIZED)
    }
}

/// `DELETE /auth`: logs out.
// cancel-safe: no await point.
async fn auth_delete(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    if shared.authorize(&headers).is_none() {
        return empty(StatusCode::UNAUTHORIZED);
    }
    shared.logout(&headers);
    Json(Value::Object(Map::new())).into_response()
}

/// `/rci` without the trailing slash.
// cancel-safe: no await point.
async fn method_not_allowed() -> StatusCode {
    StatusCode::METHOD_NOT_ALLOWED
}

/// The `name`/`mac` selector of a query string.
fn query_selector(query: &BTreeMap<String, String>) -> Option<Selector<'_>> {
    let pairs: Vec<(&str, &str)> = query
        .iter()
        .filter(|(key, _value)| matches!(key.as_str(), "name" | "mac"))
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    tree::selector(&pairs)
}

/// Answers a read of `path`.
fn read(shared: &Shared, login: &str, path: &str, query: &BTreeMap<String, String>) -> Response {
    if let Some((kind, id)) = ProcessKind::from_path(path).zip(query.get("id")) {
        return shared.poll_process(kind, id).map_or_else(
            || empty(StatusCode::NOT_FOUND),
            |value| Json(value).into_response(),
        );
    }
    let selector = query_selector(query);
    let found = match path.strip_prefix("show/") {
        Some("last-change") => Some(shared.last_change()),
        Some(rest) => shared.show(rest, selector),
        None if path == "whoami" => lock(&shared.accounts)
            .iter()
            .find(|account| account.login == login)
            .map(|account| serde_json::json!({"name": account.login, "tags": account.tags})),
        None => tree::get(&lock(&shared.settings), &segments(path), selector),
    };
    found.map_or_else(
        || empty(StatusCode::NOT_FOUND),
        |value| Json(value).into_response(),
    )
}

/// `GET /rci/`: the whole settings tree.
// cancel-safe: no await point.
async fn rci_get_root(State(shared): State<Arc<Shared>>) -> Response {
    Json(lock(&shared.settings).clone()).into_response()
}

/// `GET /rci/<path>`.
// cancel-safe: no await point.
async fn rci_get(
    State(shared): State<Arc<Shared>>,
    Extension(Login(login)): Extension<Login>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    let session = shared.session_id(&headers);
    if let Some(replayed) = shared.replay.next(&path, session.clone()) {
        return replayed;
    }
    if query.is_empty()
        && let Some(chunk) = shared.continue_command(&path, session.as_deref())
    {
        return Json(chunk).into_response();
    }
    let resource = path.trim_end_matches('/');
    if shared.faults.show_requires_post.contains(resource)
        || shared.faults.show_absent.contains(resource)
    {
        return empty(StatusCode::NOT_FOUND);
    }
    if shared
        .faults
        .show_get_not_allowed
        .contains(path.trim_end_matches('/'))
    {
        return empty(StatusCode::METHOD_NOT_ALLOWED);
    }
    if let Some(text) = shared.faults.show_text.get(path.trim_end_matches('/')) {
        return text.clone().into_response();
    }
    if shared.reject_read(&path) {
        return empty(StatusCode::INTERNAL_SERVER_ERROR);
    }
    read(&shared, &login, &path, &query)
}

/// Consumes one bounded failure of `faults` whose substring `text` contains.
fn consume_fault(bounded: &Mutex<Vec<ParseFault>>, text: &str) -> bool {
    let mut faults = lock(bounded);
    let matching = faults
        .iter_mut()
        .find(|state| state.remaining > 0 && text.contains(&state.substring));
    let rejected = matching.is_some();
    if let Some(state) = matching {
        state.remaining = state.remaining.saturating_sub(1);
    }
    drop(faults);
    rejected
}

/// `POST /rci/`: batch endpoint at the root.
// cancel-safe: no await point after the body is read.
async fn rci_post_root(
    State(shared): State<Arc<Shared>>,
    Extension(record): Extension<request_log::RecordIndex>,
    body: Bytes,
) -> Response {
    if !body.windows(8).any(|window| window == b"\"parse\":")
        && shared.reject_read(&String::from_utf8_lossy(&body))
    {
        return empty(StatusCode::INTERNAL_SERVER_ERROR);
    }
    parse_body(&body).map_or_else(
        || empty(StatusCode::BAD_REQUEST),
        |parsed| {
            request_log::record_commands(&shared, record, &parsed);
            if shared.rc_fails(&parsed) {
                return empty(StatusCode::INTERNAL_SERVER_ERROR);
            }
            let mut answer = shared.post("", &parsed);
            if let Value::Array(answers) = &mut answer {
                answers.truncate(
                    answers
                        .len()
                        .saturating_sub(shared.faults.batch_answers_dropped),
                );
            }
            let status = shared
                .faults
                .help_status
                .filter(|_| is_help_batch(&parsed))
                .unwrap_or(StatusCode::OK);
            (status, Json(answer)).into_response()
        },
    )
}

/// Whether a root POST body carries a `help` item.
fn is_help_batch(body: &Value) -> bool {
    body.as_array()
        .is_some_and(|items| items.iter().any(|item| item.get("help").is_some()))
}

/// `POST /rci/<path>`.
// cancel-safe: no await point after the body is read.
async fn rci_post(
    State(shared): State<Arc<Shared>>,
    Extension(Login(login)): Extension<Login>,
    Extension(record): Extension<request_log::RecordIndex>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
    body: Bytes,
) -> Response {
    let Some(parsed) = parse_body(&body) else {
        return empty(StatusCode::BAD_REQUEST);
    };
    let once_log =
        path == "show/log" && parsed.get("once").and_then(Value::as_bool).unwrap_or(false);
    if !once_log && let Some(replayed) = shared.replay.start(&path, shared.session_id(&headers)) {
        return replayed;
    }
    if shared
        .faults
        .show_absent
        .contains(path.trim_end_matches('/'))
    {
        return empty(StatusCode::NOT_FOUND);
    }
    let component_read = matches!(
        path.trim_end_matches('/'),
        continuation::COMPONENTS | "components/preview"
    );
    if (path.starts_with("show/") || component_read) && shared.reject_read(&path) {
        return empty(StatusCode::INTERNAL_SERVER_ERROR);
    }
    if path.starts_with("show/") || path == "whoami" {
        if path == "show/log" {
            let max_lines = parsed
                .get("max-lines")
                .and_then(Value::as_u64)
                .and_then(|value| usize::try_from(value).ok())
                .unwrap_or(200);
            return if once_log {
                log_once::answer(&shared, max_lines)
            } else {
                Json(shared.start_process(ProcessKind::Log, &path, shared.session_id(&headers)))
                    .into_response()
            };
        }
        if path == "show/mws/log" && shared.replay.verbatim().is_none() {
            // A simulated router has no client moving between access points; a test
            // seeds the transitions with `continued_fixture`.
            return Json(serde_json::json!({"log": {}})).into_response();
        }
        let mut params = query;
        for (key, value) in parsed.as_object().into_iter().flatten() {
            if let Some(text) = value.as_str() {
                drop(params.insert(key.clone(), text.to_owned()));
            }
        }
        return read(&shared, &login, &path, &params);
    }
    if let Some(answer) = shared.file_read(&path, &parsed) {
        return Json(answer).into_response();
    }
    if let Some(kind) = ProcessKind::from_path(&path) {
        request_log::record_tool(&shared, record, &path, &parsed);
        return Json(shared.start_process(kind, &path, shared.session_id(&headers)))
            .into_response();
    }
    match path.trim_end_matches('/') {
        continuation::COMPONENTS if shared.process_ids => {
            return Json(shared.components_list()).into_response();
        }
        continuation::COMPONENTS => {
            return Json(shared.start_components(shared.session_id(&headers))).into_response();
        }
        "components/preview" => {
            return Json(lock(&shared.components).preview()).into_response();
        }
        _ => {}
    }
    if shared.silent_noop(&path) {
        return Json(tree::status("message", "saved.")).into_response();
    }
    if let Some(result) = shared.apply_system_setting(&path, &parsed) {
        return Json(result).into_response();
    }
    let resolved = {
        let settings = lock(&shared.settings);
        tree::resolve(&settings, &segments(&path), query_selector(&query))
    };
    match resolved {
        Some((pointer, _)) => Json(shared.post(&pointer, &parsed)).into_response(),
        None => Json(Value::Object(Map::new())).into_response(),
    }
}

/// `DELETE /rci/<path>`.
// cancel-safe: no await point.
async fn rci_delete(
    State(shared): State<Arc<Shared>>,
    Path(path): Path<String>,
    Query(query): Query<BTreeMap<String, String>>,
) -> Response {
    if let Some((kind, id)) = ProcessKind::from_path(&path).zip(query.get("id")) {
        return if shared.stop_process(kind, id) {
            Json(tree::status("message", "stopped.")).into_response()
        } else {
            empty(StatusCode::NOT_FOUND)
        };
    }
    let mut settings = lock(&shared.settings);
    let removed = tree::resolve(&settings, &segments(&path), query_selector(&query))
        .is_some_and(|(pointer, _)| tree::remove(&mut settings, &pointer));
    drop(settings);
    if removed {
        Json(tree::status("message", "removed.")).into_response()
    } else {
        empty(StatusCode::NOT_FOUND)
    }
}

/// Reads a generated CLI configuration file.
// cancel-safe: no await point.
async fn ci_config(State(shared): State<Arc<Shared>>, Path(name): Path<String>) -> Response {
    if shared.reject_read(&name) {
        return empty(StatusCode::INTERNAL_SERVER_ERROR);
    }
    if let Some(text) = shared.faults.config_text.get(&name) {
        return text.clone().into_response();
    }
    match name.as_str() {
        "running-config.txt" => shared.config_text(false).into_response(),
        "startup-config.txt" => shared.config_text(true).into_response(),
        _ => empty(StatusCode::NOT_FOUND),
    }
}

/// Uploads startup configuration text; a later reboot applies it to running state.
// cancel-safe: no await point after the body is read.
async fn fui_upload(
    State(shared): State<Arc<Shared>>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    if name != "startup-config.txt" {
        return empty(StatusCode::NOT_FOUND);
    }
    match from_utf8(&body) {
        Ok(text) if shared.upload(text) => {
            Json(tree::status("message", "uploaded.")).into_response()
        }
        Ok(_) | Err(_) => empty(StatusCode::BAD_REQUEST),
    }
}

/// Uploads startup configuration through the `/fui/` multipart endpoint.
// cancel-safe: no await point after the body is read.
async fn fui_multipart(State(shared): State<Arc<Shared>>, body: Bytes) -> Response {
    let Some(file_header) = body
        .windows(b"filename=\"startup-config.txt\"".len())
        .position(|window| window == b"filename=\"startup-config.txt\"")
    else {
        return empty(StatusCode::BAD_REQUEST);
    };
    let marker = b"\r\n\r\n";
    let Some(relative_header_end) = body.get(file_header..).and_then(|remaining| {
        remaining
            .windows(marker.len())
            .position(|window| window == marker)
    }) else {
        return empty(StatusCode::BAD_REQUEST);
    };
    let start = file_header
        .saturating_add(relative_header_end)
        .saturating_add(marker.len());
    let Some(payload) = body.get(start..) else {
        return empty(StatusCode::BAD_REQUEST);
    };
    let Some(end) = payload.windows(4).rposition(|window| window == b"\r\n--") else {
        return empty(StatusCode::BAD_REQUEST);
    };
    match payload.get(..end).and_then(|bytes| from_utf8(bytes).ok()) {
        Some(text) if shared.upload(text) => {
            Json(tree::status("message", "uploaded.")).into_response()
        }
        Some(_) | None => empty(StatusCode::BAD_REQUEST),
    }
}

/// The complete axum router over `shared`.
pub(crate) fn router(shared: Arc<Shared>) -> Router {
    let rci = Router::new()
        .route("/rci", any(method_not_allowed))
        .route("/rci/", get(rci_get_root).post(rci_post_root))
        .route(
            "/rci/{*path}",
            get(rci_get).post(rci_post).delete(rci_delete),
        )
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&shared),
            require_session,
        ));
    let files = Router::new()
        .route("/ci/{name}", get(ci_config))
        .route("/fui/", post(fui_multipart))
        .route("/fui/{name}", put(fui_upload))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&shared),
            require_session,
        ));
    Router::new()
        .route("/auth", get(auth_get).post(auth_post).delete(auth_delete))
        .merge(rci)
        .merge(files)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&shared),
            inject_faults,
        ))
        .layer(middleware::map_response(security_headers))
        .with_state(shared)
}
