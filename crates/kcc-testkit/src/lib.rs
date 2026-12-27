//! Shared test fixtures and fake router helpers.
//!
//! [`FakeRouter`] simulates the HTTP surface of a KeeneticOS/NetcrazeOS router: the
//! `x-ndw2-interactive` login on `/auth`, the RCI settings tree on `/rci/`, and `show`
//! responses served from per-model fixtures. Behaviour that is not taken from captured
//! router traffic is listed in `BEHAVIOUR.md` next to this crate's manifest.
//!
//! ```no_run
//! # async fn demo() -> std::io::Result<()> {
//! let (addr, handle) = kcc_testkit::FakeRouter::spawn().await?;
//! // talk to http://{addr}/auth ...
//! handle.shutdown().await
//! # }
//! ```
// `dead_code_pub_in_binary` fires on the public API only in the lib unit-test
// binary; rustc accepts an expect for it at crate level alone.
#![cfg_attr(
    test,
    expect(
        dead_code_pub_in_binary,
        reason = "public API: unused inside the unit-test harness"
    )
)]

extern crate alloc;

pub mod anonymize;
pub mod auth_fixture;
mod auth_fixture_digest;
mod auth_fixture_ndw4;
pub mod blocking_gate;
pub mod bracket;
pub mod capture;
mod cli_engine;
mod components;
mod config_state;
mod connection_fault;
pub mod entware_install;
pub mod entware_ssh;
pub mod failsafe;
pub mod fake_elasticsearch;
pub mod fake_idp;
pub mod fake_loki;
pub mod fake_telegram;
pub mod firmware_update;
mod fixtures;
pub mod help;
mod help_catalog;
mod inflight;
pub mod leak;
pub mod live_matrix;
#[cfg(unix)]
mod local_socket;
pub mod log_capture;
pub mod migration;
pub mod model;
pub mod ndw2;
pub mod ndw4_account;
pub mod ndw4_finish;
mod ntp;
pub mod outbound;
mod projection;
pub mod saved_config;
mod server;
pub mod stall;
pub mod time;
pub mod tls;
pub mod toml_text;
mod tree;
pub mod vlan_ports;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use core::{
    error::Error,
    fmt,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

use axum::{
    http::{HeaderValue, Method, StatusCode},
    serve::Listener as AxumListener,
};
use kcc_config::config_text::ParseError;
use serde_json::{Map, Value};
#[cfg(unix)]
use tokio::runtime;
use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};
use zeroize::Zeroizing;

use crate::{
    model::Profile,
    server::{Account, Shared},
    time::{Clock, SystemClock},
};

/// Login of the user created when the builder is given none.
pub const DEFAULT_LOGIN: &str = "admin";

/// Password of the user created when the builder is given none.
pub const DEFAULT_PASSWORD: &str = "admin";

/// Default session lifetime, matching `Max-Age=300` on real routers.
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(300);

/// Largest accepted request body in bytes; larger bodies get 413.
pub const MAX_BODY_BYTES: usize = server::MAX_BODY_BYTES;

/// Writes `contents` to `dir/name` readable by its owner only (mode 0600 on unix), as
/// kcc requires of every secret file it reads, and returns the path.
///
/// # Errors
///
/// Returns the I/O error of the write or the permission change.
#[inline]
pub fn write_secret_file(dir: &Path, name: &str, contents: &str) -> io::Result<PathBuf> {
    let path = dir.join(name);
    fs::write(&path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(path)
}

/// Per-instance fault injection controls for workflow tests.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct FaultInjection {
    /// RCI paths whose writes acknowledge but do not mutate state.
    silent_noop_paths: BTreeSet<String>,
    /// The transfer code `ndns get-update` answers; a fixed synthetic one when unset.
    transfer_code: Option<String>,
    /// Return HTTP 500 after this many requests have completed normally.
    fail_after_requests: Option<u64>,
    /// Artificial delay before each request.
    latency: Duration,
    /// Clear all sessions after this many authenticated requests.
    session_drop_after_requests: Option<u64>,
    /// Refuse attempts to take the management bridge down.
    refuse_management_bridge_down: bool,
    /// Parser substrings, each with its bounded number of matching failures.
    fail_parse_matching: Vec<(String, usize)>,
    /// The message of every injected parser failure; `None` keeps the default text.
    parse_failure_message: Option<String>,
    /// Read substrings, each with its bounded number of matching HTTP 500 answers.
    fail_read_matching: Vec<(String, usize)>,
    /// Whether one single-route removal wipes every static route in that address family.
    route_wipe_on_remove: bool,
    /// Whether one port-forward removal clears every port forward.
    forward_wipe_on_remove: bool,
    /// The timer commands acknowledged without being carried out.
    fail_safe_ignored: failsafe::Ignored,
    /// How `show last-change` reports the fail-safe timer.
    fail_safe_shape: failsafe::FailSafeShape,
    /// The period of a fail-safe mode that is already on when the router starts.
    fail_safe_on: Option<u64>,
    /// Root batch items containing this JSON pointer return an error without applying.
    refuse_batch_pointer: Option<String>,
    /// Show resources whose `GET` answers 404 while `POST` answers normally.
    show_requires_post: BTreeSet<String>,
    /// Show resources whose `GET` answers 405 while `POST` answers normally.
    show_get_not_allowed: BTreeSet<String>,
    /// Show resources whose `GET` and `POST` both answer 404.
    show_absent: BTreeSet<String>,
    /// Show resources whose `GET` answers 200 with this text instead of JSON.
    show_text: BTreeMap<String, String>,
    /// Configuration files whose `GET /ci/<name>` answers this text instead of the
    /// generated configuration.
    config_text: BTreeMap<String, String>,
    /// JSON pointers into the `show rc` answer, each replaced by its value.
    rc_overrides: Vec<(String, Value)>,
    /// Answers left out at the end of every root batch reply.
    batch_answers_dropped: usize,
    /// Parser command whose connection is lost before or after application.
    disconnect_parse: Option<(String, bool)>,
    /// `show version` probes answered after `components commit` before the reboot window.
    components_commit_answers: u32,
    /// What the restart after `components commit` does with the staged changes.
    components_restart: components::Restart,
    /// How the simulated Entware installer goes wrong, if it does.
    entware_install: Option<entware_install::InstallFault>,
    /// Path substrings whose answers announce more bytes than they send, then close.
    cut_body: Vec<String>,
    /// Path substrings whose requests are read and the connection closed unanswered.
    close_before_answer: Vec<String>,
    /// What answers a `help` item.
    help_source: HelpSource,
    /// Prefixes of a `help` item with the answer planted for each, in place of the
    /// catalog's.
    help_answers: BTreeMap<String, Value>,
    /// The HTTP status of every root answer to a `help` item; `None` is 200.
    help_status: Option<StatusCode>,
}

/// What answers the fake router's `help` items.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum HelpSource {
    /// The catalog of the router's firmware line and model.
    #[default]
    Catalog,
    /// The synthetic command tree of `fixtures/help-tree.json`.
    Tree,
    /// A router that has no such command: an error status.
    Unknown,
}

impl FaultInjection {
    /// Answers every `help` item as a router that does not know the command does: with
    /// an error status, as an older firmware would.
    #[inline]
    #[must_use]
    pub const fn help_unknown(mut self) -> Self {
        self.help_source = HelpSource::Unknown;
        self
    }

    /// Answers every `help` item from the synthetic command tree of
    /// `fixtures/help-tree.json` ([`help::TREE`]), the tree the `kcc-capture --complete`
    /// crawler tests walk, instead of the catalog of the router's firmware line.
    #[inline]
    #[must_use]
    pub const fn help_from_tree(mut self) -> Self {
        self.help_source = HelpSource::Tree;
        self
    }

    /// Answers a `help` prefix, exactly as given (a trailing space included), with
    /// `answer` as the members of its `{"help": {..}}` entry, in place of the catalog's.
    #[inline]
    #[must_use]
    pub fn help_answer<P>(mut self, prefix: P, answer: Value) -> Self
    where
        P: Into<String>,
    {
        drop(self.help_answers.insert(prefix.into(), answer));
        self
    }

    /// Answers every root `help` item with `status` and its usual body, as a router (or a
    /// proxy in front of it) that signals success with another code than 200 would.
    #[inline]
    #[must_use]
    pub const fn help_status(mut self, status: StatusCode) -> Self {
        self.help_status = Some(status);
        self
    }

    /// Answers every request whose path contains `path_substring` with 200 and a
    /// `Content-Length` larger than the bytes it sends, then closes the connection.
    #[inline]
    #[must_use]
    pub fn cut_body<S>(mut self, path_substring: S) -> Self
    where
        S: Into<String>,
    {
        self.cut_body.push(path_substring.into());
        self
    }

    /// Reads every request whose path contains `path_substring` and closes its
    /// connection without a status line.
    #[inline]
    #[must_use]
    pub fn close_before_answer<S>(mut self, path_substring: S) -> Self
    where
        S: Into<String>,
    {
        self.close_before_answer.push(path_substring.into());
        self
    }

    /// Drops connections after applying a matching parser command.
    #[inline]
    #[must_use]
    pub fn disconnect_after_parse(mut self, command: String) -> Self {
        self.disconnect_parse = Some((command, true));
        self
    }

    /// Drops connections without applying a matching parser command.
    #[inline]
    #[must_use]
    pub fn disconnect_before_parse(mut self, command: String) -> Self {
        self.disconnect_parse = Some((command, false));
        self
    }
    /// Refuses matching root batch items inside the normal HTTP 200 response.
    #[inline]
    #[must_use]
    pub fn refuse_batch_pointer(mut self, pointer: String) -> Self {
        self.refuse_batch_pointer = Some(pointer);
        self
    }

    /// Answers `GET /rci/<path>` for the show resource `path` (for example
    /// `show/clock/date`) with 404, as a router that serves it only by `POST` does;
    /// `POST /rci/<path>` still answers normally.
    #[inline]
    #[must_use]
    pub fn show_requires_post<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        let _: bool = self.show_requires_post.insert(path.into());
        self
    }

    /// Answers `GET /rci/<path>` for the show resource `path` (for example
    /// `show/ip/route`) with 200 and `text` as a plain body instead of JSON.
    #[inline]
    #[must_use]
    pub fn show_answers_text<S, T>(mut self, path: S, text: T) -> Self
    where
        S: Into<String>,
        T: Into<String>,
    {
        drop(self.show_text.insert(path.into(), text.into()));
        self
    }

    /// Answers `GET /ci/<name>` for the configuration file `name` (for example
    /// `running-config.txt`) with 200 and `text` instead of the generated configuration.
    #[inline]
    #[must_use]
    pub fn config_answers_text<S, T>(mut self, name: S, text: T) -> Self
    where
        S: Into<String>,
        T: Into<String>,
    {
        drop(self.config_text.insert(name.into(), text.into()));
        self
    }

    /// Replaces the value at JSON `pointer` (for example `/user`) of every `show rc` answer
    /// with `value`, creating missing parents, so a test can serve a shape the profile never
    /// produces.
    #[inline]
    #[must_use]
    pub fn rc_override<S>(mut self, pointer: S, value: Value) -> Self
    where
        S: Into<String>,
    {
        self.rc_overrides.push((pointer.into(), value));
        self
    }

    /// Answers `GET /rci/<path>` for the show resource `path` with 405 Method Not Allowed;
    /// `POST /rci/<path>` still answers normally.
    #[inline]
    #[must_use]
    pub fn show_get_not_allowed<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        let _: bool = self.show_get_not_allowed.insert(path.into());
        self
    }

    /// Answers `GET` and `POST /rci/<path>` for the show resource `path` (for example
    /// `show/ip/route`) with 404, as a firmware without that resource does.
    #[inline]
    #[must_use]
    pub fn show_absent<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        let _: bool = self.show_absent.insert(path.into());
        self
    }

    /// Answers every root batch with one element fewer than it had items: the last
    /// item is applied but its answer is missing.
    #[inline]
    #[must_use]
    pub const fn short_batch_reply(mut self) -> Self {
        self.batch_answers_dropped = 1;
        self
    }

    /// Adds one RCI path whose writes become acknowledged no-ops.
    #[inline]
    #[must_use]
    pub fn silent_noop_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        let _: bool = self.silent_noop_paths.insert(path.into());
        self
    }

    /// Sets the transfer code that `ndns get-update` answers (a test builds its own marker).
    #[inline]
    #[must_use]
    pub fn transfer_code<S>(mut self, code: S) -> Self
    where
        S: Into<String>,
    {
        self.transfer_code = Some(code.into());
        self
    }

    /// Starts returning HTTP 500 after `count` requests.
    #[inline]
    #[must_use]
    pub const fn fail_after_requests(mut self, count: u64) -> Self {
        self.fail_after_requests = Some(count);
        self
    }

    /// Adds artificial request latency.
    #[inline]
    #[must_use]
    pub const fn latency(mut self, latency: Duration) -> Self {
        self.latency = latency;
        self
    }

    /// Drops every session after `count` authenticated requests.
    #[inline]
    #[must_use]
    pub const fn session_drop_after_requests(mut self, count: u64) -> Self {
        self.session_drop_after_requests = Some(count);
        self
    }

    /// Refuses `interface Bridge0 down` parser commands.
    #[inline]
    #[must_use]
    pub const fn refuse_management_bridge_down(mut self, enabled: bool) -> Self {
        self.refuse_management_bridge_down = enabled;
        self
    }

    /// Makes the next `times` parser lines containing `substring` return an RCI error.
    ///
    /// Calls accumulate: each substring keeps its own count, and a line is rejected by the
    /// first substring it contains that still has failures left.
    #[inline]
    #[must_use]
    pub fn fail_parse_matching<S>(mut self, substring: S, times: usize) -> Self
    where
        S: Into<String>,
    {
        self.fail_parse_matching.push((substring.into(), times));
        self
    }

    /// Sets the message the injected parser failures answer with.
    #[inline]
    #[must_use]
    pub fn parse_failure_message<S>(mut self, message: S) -> Self
    where
        S: Into<String>,
    {
        self.parse_failure_message = Some(message.into());
        self
    }

    /// Answers the next `times` reads containing `substring` with HTTP 500: a `show`
    /// path such as `show/media`, the POST of a components read (`components/list`,
    /// `components/preview`), the body of a root `POST` such as `"rc":{"user"`, or a
    /// configuration file name such as `running-config.txt`. Parser lines are never matched.
    #[inline]
    #[must_use]
    pub fn fail_read_matching<S>(mut self, substring: S, times: usize) -> Self
    where
        S: Into<String>,
    {
        self.fail_read_matching.push((substring.into(), times));
        self
    }

    /// Arms the simulated incident where one route removal wipes its static route family.
    #[inline]
    #[must_use]
    pub const fn route_wipe_on_remove(mut self, enabled: bool) -> Self {
        self.route_wipe_on_remove = enabled;
        self
    }

    /// Arms the simulated incident where one `no ip static` removal clears every port forward
    /// of the router, not only the one it names.
    #[inline]
    #[must_use]
    pub const fn forward_wipe_on_remove(mut self, enabled: bool) -> Self {
        self.forward_wipe_on_remove = enabled;
        self
    }

    /// Acknowledges `system configuration fail-safe timer reboot <s>` as armed while the
    /// timer stays off, so `show last-change` keeps reporting it inactive.
    #[inline]
    #[must_use]
    pub const fn fail_safe_arm_noop(mut self, enabled: bool) -> Self {
        self.fail_safe_ignored = self.fail_safe_ignored.ignoring_arm(enabled);
        self
    }

    /// Acknowledges `no system configuration fail-safe timer` as disarmed while the timer
    /// stays armed, so `show last-change` keeps reporting it armed.
    #[inline]
    #[must_use]
    pub const fn fail_safe_disarm_noop(mut self, enabled: bool) -> Self {
        self.fail_safe_ignored = self.fail_safe_ignored.ignoring_disarm(enabled);
        self
    }

    /// Makes `show last-change` report the fail-safe timer in `shape` instead of a 5.1.10
    /// router's.
    #[inline]
    #[must_use]
    pub fn fail_safe_shape(mut self, shape: failsafe::FailSafeShape) -> Self {
        self.fail_safe_shape = shape;
        self
    }

    /// Starts with the fail-safe mode already on with a `seconds` timer and no countdown,
    /// as an owner who enabled it left it.
    #[inline]
    #[must_use]
    pub const fn fail_safe_on(mut self, seconds: u64) -> Self {
        self.fail_safe_on = Some(seconds);
        self
    }

    /// Keeps answering after `components commit` until `probes` `show version` reads were
    /// answered, as a real router does while it downloads and flashes, and starts the
    /// reboot window at the next one.
    #[inline]
    #[must_use]
    pub const fn components_commit_answers(mut self, probes: u32) -> Self {
        self.components_commit_answers = probes;
        self
    }

    /// Makes the simulated Entware installer started by `opkg disk <disk> <url>` go wrong as
    /// `fault` says.
    #[inline]
    #[must_use]
    pub const fn entware_install(mut self, fault: entware_install::InstallFault) -> Self {
        self.entware_install = Some(fault);
        self
    }

    /// Restarts after `components commit` without applying the staged component changes,
    /// as after a failed flash.
    #[inline]
    #[must_use]
    pub const fn components_commit_discards(mut self, enabled: bool) -> Self {
        self.components_restart = if enabled {
            components::Restart::Discards
        } else {
            components::Restart::Applies
        };
        self
    }
}

/// Sanitized metadata for one request observed by a fake router.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct RequestRecord {
    /// HTTP method.
    method: Method,
    /// URI path without a query string.
    path: String,
    /// Query pairs sorted by key and value.
    query: Vec<(String, String)>,
    /// Root parser lines in body order; `None` for a line with a secret-bearing field.
    commands: Vec<Option<String>>,
    /// The prefixes of every root `help` item in body order, exactly as sent.
    help: Vec<String>,
    /// Every root `show` item that carries arguments: the command's words and its argument
    /// object, in body order.
    shows: Vec<(String, Value)>,
}

impl RequestRecord {
    /// Returns the HTTP method.
    #[inline]
    #[must_use]
    pub const fn method(&self) -> &Method {
        &self.method
    }

    /// Returns the URI path without a query string.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns sorted query pairs.
    #[inline]
    #[must_use]
    pub fn query(&self) -> &[(String, String)] {
        &self.query
    }

    /// Returns the last parser line of this request when it contains no secret-bearing
    /// command field; see [`Self::commands`] for every line of a batch.
    #[inline]
    #[must_use]
    pub fn command(&self) -> Option<&str> {
        self.commands.last().and_then(Option::as_deref)
    }

    /// Returns every root parser line of this request in body order, `None` for a line
    /// that contains a secret-bearing command field.
    #[inline]
    pub fn commands(&self) -> impl Iterator<Item = Option<&str>> {
        self.commands.iter().map(Option::as_deref)
    }

    /// Returns the prefix of every root `help` item of this request in body order,
    /// exactly as the client sent it. A `help` item completes a command and runs none.
    #[inline]
    pub fn help_prefixes(&self) -> impl Iterator<Item = &str> {
        self.help.iter().map(String::as_str)
    }

    /// Returns every root `show` item in body order as the command's words (`show interface
    /// spectrum rrd`) and the argument object the client sent with it. The object is the
    /// innermost member of the nested command, so a read of a name or a MAC address is seen
    /// as the data it is.
    #[inline]
    pub fn show_arguments(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.shows.iter().map(|(path, args)| (path.as_str(), args))
    }
}

/// A user to create on the fake router.
#[derive(Clone)]
struct UserSpec {
    /// Login name.
    login: String,
    /// Plain password; hashed with the realm at build time.
    password: Zeroizing<String>,
    /// Tags reported by `whoami`.
    tags: Vec<String>,
}

impl fmt::Debug for UserSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserSpec")
            .field("login", &self.login)
            .field("password", &"[REDACTED]")
            .field("tags", &self.tags)
            .finish()
    }
}

/// Configures a [`FakeRouter`].
#[derive(Debug, Clone)]
#[must_use]
pub struct FakeRouterBuilder {
    /// Model and firmware line.
    profile: Profile,
    /// Realm override.
    realm: Option<String>,
    /// `show version` title override.
    title: Option<String>,
    /// `show version` release override.
    release: Option<String>,
    /// Users; empty means one default admin.
    users: Vec<UserSpec>,
    /// Session lifetime.
    ttl: Duration,
    /// Time source.
    clock: Arc<dyn Clock>,
    /// Fault injection controls.
    faults: FaultInjection,
    /// Per-path show fixture replacements for focused integration scenarios.
    show_overrides: BTreeMap<String, Value>,
    /// `show rc` answers replacing whole roots, keyed by JSON pointer.
    rc_overrides: Map<String, Value>,
    /// Captured answers of continued exchanges, keyed by resource path.
    continued: BTreeMap<String, Vec<Value>>,
    /// Whether `show` and `show rc` answer only from the fixtures, verbatim.
    replayed: bool,
    /// Whether an interface owns the loopback address the fake is reached on.
    reached_directly: bool,
    /// Whether background commands answer with a process id instead of continuing in the
    /// session.
    process_ids: bool,
    /// What configuration reads show of account passwords.
    user_passwords: config_state::UserPasswords,
    /// The removed custom DNS filter profiles the profile list still holds; `None` when a
    /// removal leaves nothing behind.
    filter_profile_residue: Option<BTreeSet<String>>,
}

impl FakeRouterBuilder {
    /// Overrides the authentication realm (default: the model's realm).
    #[inline]
    pub fn realm<S>(mut self, realm: S) -> Self
    where
        S: Into<String>,
    {
        self.realm = Some(realm.into());
        self
    }

    /// Overrides the firmware `title` and `release` reported by `show version`.
    #[inline]
    pub fn firmware<T, R>(mut self, title: T, release: R) -> Self
    where
        T: Into<String>,
        R: Into<String>,
    {
        self.title = Some(title.into());
        self.release = Some(release.into());
        self
    }

    /// Adds a user with `password` and `tags`.
    #[inline]
    pub fn user<L, P, I>(mut self, login: L, password: P, tags: I) -> Self
    where
        L: Into<String>,
        P: Into<String>,
        I: IntoIterator,
        I::Item: Into<String>,
    {
        self.users.push(UserSpec {
            login: login.into(),
            password: Zeroizing::new(password.into()),
            tags: tags.into_iter().map(Into::into).collect(),
        });
        self
    }

    /// Sets the session lifetime (default [`DEFAULT_SESSION_TTL`]).
    #[inline]
    pub const fn session_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Replaces the time source, e.g. with a [`time::MockClock`].
    #[inline]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Replaces the per-instance fault injection controls.
    #[inline]
    pub fn faults(mut self, faults: FaultInjection) -> Self {
        self.faults = faults;
        self
    }

    /// Replaces one embedded `show` fixture at `path`.
    #[inline]
    pub fn show_fixture<S>(mut self, path: S, value: Value) -> Self
    where
        S: Into<String>,
    {
        drop(self.show_overrides.insert(path.into(), value));
        self
    }

    /// Replaces the `show rc` answer for the root at the JSON pointer `root_pointer`.
    ///
    /// The value answers whenever a `show rc` request reaches that root (such as `/user`
    /// or `/ip/policy`). A top-level root whose `value` is the router's error status (an
    /// object holding only a `status` list with an error, as a captured "not found")
    /// answers like a node the running configuration lacks: that status for the whole node
    /// or one path below it, HTTP 500 with an empty body for two or more sub-keys under it.
    #[inline]
    pub fn rc_fixture<S>(mut self, root_pointer: S, value: Value) -> Self
    where
        S: Into<String>,
    {
        drop(self.rc_overrides.insert(root_pointer.into(), value));
        self
    }

    /// Replays the continued exchange `answers` at the resource `path` (such as
    /// `tools/ping`): a POST to `path` answers with the first value and restarts the
    /// exchange for its session, and each following `GET` of `path` in the same session
    /// (any query) with the next one; the last value repeats, and a session that started
    /// none reads 404. A string value is answered as plain text.
    #[inline]
    pub fn continued_fixture<S>(mut self, path: S, answers: Vec<Value>) -> Self
    where
        S: Into<String>,
    {
        drop(self.continued.insert(path.into(), answers));
        self
    }

    /// Replays a captured router: every `show` read answers with its
    /// [`show_fixture`](Self::show_fixture) exactly as given (no running-configuration
    /// projection, no simulated state) or 404 without one, and `show rc` answers only from
    /// the [`rc_fixture`](Self::rc_fixture) roots (a root without one is absent).
    #[inline]
    pub const fn replayed(mut self) -> Self {
        self.replayed = true;
        self
    }

    /// With `true`, background commands answer with a process id instead of continuing.
    ///
    /// `tools *`, the `show log` stream and `mws log` then start a process: the POST answers
    /// `{"process":{"id":..}}`, `GET ?id=` polls it until a final `reply`, and
    /// `DELETE ?id=` stops it; `components list` answers the list at once.
    ///
    /// By default they follow the session continuation of KN-1811 on 5.1.10: the POST
    /// answers the first output chunk with `"continued": true`, each `GET` of the same
    /// resource without a query in the same session answers the next one, the last chunk
    /// has no `continued`, and signing the session out ends the command. `tools *` chunks
    /// carry a `message` array of output lines; `components list` answers one empty
    /// continued chunk and then the list.
    #[inline]
    pub const fn process_ids(mut self, enabled: bool) -> Self {
        self.process_ids = enabled;
        self
    }

    /// Answers as KeeneticOS 5.2.2 does about account passwords: the running and startup
    /// configurations and `show rc user` hold no password of any account, while the router
    /// still takes the password commands and signs accounts in with them.
    #[inline]
    pub const fn hides_user_passwords(mut self) -> Self {
        self.user_passwords = config_state::UserPasswords::Hidden;
        self
    }

    /// Answers as KeeneticOS 5.2.2 does after `no dns-proxy filter profile <name>`: the
    /// configuration has no line of the profile, and the profile list of `show rc` and
    /// `show sc` still holds it.
    #[inline]
    pub fn keeps_removed_filter_profiles(mut self) -> Self {
        self.filter_profile_residue = Some(BTreeSet::new());
        self
    }

    /// Lists `Loopback0` owning `127.0.0.1`, the address the fake is reached on, as a router
    /// kcc reaches directly lists the interface whose address kcc connects to.
    ///
    /// Without it no interface owns that address, as on a router kcc reaches through address
    /// translation or a relay, so kcc cannot tell which interface carries its connection. An
    /// `interface` [`show_fixture`](Self::show_fixture) replaces the whole list either way.
    #[inline]
    pub const fn reached_directly(mut self) -> Self {
        self.reached_directly = true;
        self
    }

    /// Builds the router state from the profile's fixtures.
    ///
    /// # Errors
    ///
    /// [`BuildError`] when the realm is not a valid header value or an embedded fixture
    /// does not parse.
    #[inline]
    pub fn build(self) -> Result<FakeRouter, BuildError> {
        let model = self.profile.model();
        let firmware = self.profile.firmware();
        let realm = self.realm.unwrap_or_else(|| model.realm().to_owned());
        if realm.contains('"') || HeaderValue::from_str(&realm).is_err() {
            return Err(BuildError::InvalidRealm);
        }
        let title = self.title.unwrap_or_else(|| firmware.title().to_owned());
        let release = self
            .release
            .unwrap_or_else(|| firmware.release().to_owned());
        let (settings, mut show, startup_config) =
            fixtures::load(self.profile, &title, &release).map_err(BuildError::Fixture)?;
        if self.reached_directly
            && let Some(Value::Object(interfaces)) = show.get_mut("interface")
        {
            drop(interfaces.insert(
                "Loopback0".to_owned(),
                serde_json::json!({"id":"Loopback0","interface-name":"Loopback0","type":"Loopback",
                    "link":"up","state":"up","address":Ipv4Addr::LOCALHOST.to_string(),"mask":"255.0.0.0"}),
            ));
        }
        let verbatim = self.replayed.then(|| {
            self.show_overrides
                .iter()
                .map(|(path, value)| (path.clone(), value.clone()))
                .collect::<Map<String, Value>>()
        });
        for (path, value) in self.show_overrides {
            drop(show.insert(path, value));
        }
        let mut config = config_state::ConfigState::new(startup_config, model.hw_id(), &title)
            .map_err(BuildError::ConfigFixture)?;
        config.seed_membership(&settings);
        config.show_user_passwords(self.user_passwords);
        config.keep_removed_filter_profiles(self.filter_profile_residue);
        let mut users = self.users;
        if users.is_empty() {
            users.push(UserSpec {
                login: DEFAULT_LOGIN.to_owned(),
                password: Zeroizing::new(DEFAULT_PASSWORD.to_owned()),
                tags: vec!["cli".to_owned(), "http-proxy".to_owned()],
            });
        }
        let accounts = users
            .into_iter()
            .map(|user| {
                let ha1 = ndw2::ha1(&user.login, &realm, &user.password);
                Account::new(user.login, ha1, user.tags)
            })
            .collect();
        let help_catalog = help_catalog::catalog_for(firmware, model.hw_id());
        let shared = Shared::new(
            server::random_upper(12),
            realm,
            model.product().to_owned(),
            accounts,
            self.ttl,
            self.clock,
            settings,
            show,
            config,
            self.faults,
        )
        .with_help_catalog(help_catalog)
        .with_rc_overrides(self.rc_overrides)
        .with_replay(self.continued, verbatim)
        .with_process_ids(self.process_ids);
        Ok(FakeRouter {
            shared: Arc::new(shared),
        })
    }
}

/// Why a [`FakeRouterBuilder`] could not build.
#[derive(Debug)]
#[non_exhaustive]
pub enum BuildError {
    /// The realm contains `"` or is not a valid HTTP header value.
    InvalidRealm,
    /// An embedded fixture does not parse.
    Fixture(serde_json::Error),
    /// An embedded startup configuration does not parse.
    ConfigFixture(ParseError),
}

impl fmt::Display for BuildError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRealm => f.write_str("realm is not a valid header value"),
            Self::Fixture(_) => f.write_str("embedded fixture does not parse"),
            Self::ConfigFixture(_) => f.write_str("embedded startup configuration does not parse"),
        }
    }
}

impl Error for BuildError {
    #[inline]
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidRealm => None,
            Self::Fixture(source) => Some(source),
            Self::ConfigFixture(source) => Some(source),
        }
    }
}

/// An in-memory fake router; clones share state.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FakeRouter {
    /// State shared with the handlers.
    shared: Arc<Shared>,
}

impl FakeRouter {
    /// Enables opt-in migration scenarios without altering ordinary model fixtures.
    #[inline]
    #[must_use]
    pub fn with_migration(self, fixture: migration::Fixture) -> Self {
        self.shared.configure_migration(fixture);
        self
    }

    /// Answers `components check-update` with `update` (by default the command is
    /// unknown to the fake).
    #[inline]
    #[must_use]
    pub fn with_firmware_update(self, update: firmware_update::FirmwareUpdate) -> Self {
        self.shared.configure_firmware_update(update);
        self
    }

    /// A builder for `profile` with defaults: model realm, profile firmware, one
    /// `admin`/`admin` user, 300 s sessions and the system clock.
    #[inline]
    pub fn builder(profile: Profile) -> FakeRouterBuilder {
        FakeRouterBuilder {
            profile,
            realm: None,
            title: None,
            release: None,
            users: Vec::new(),
            ttl: DEFAULT_SESSION_TTL,
            clock: Arc::new(SystemClock::new()),
            faults: FaultInjection::default(),
            show_overrides: BTreeMap::new(),
            rc_overrides: Map::new(),
            continued: BTreeMap::new(),
            replayed: false,
            reached_directly: false,
            process_ids: false,
            user_passwords: config_state::UserPasswords::default(),
            filter_profile_residue: None,
        }
    }

    /// Spawns the default router (`KN-1811`, 5.1) on an ephemeral loopback port.
    ///
    /// # Errors
    ///
    /// I/O errors from binding the listener; a fixture error is reported as
    /// [`io::ErrorKind::InvalidData`].
    // cancel-safe: dropping the future before the bind completes leaves nothing running.
    #[inline]
    pub async fn spawn() -> io::Result<(SocketAddr, Handle)> {
        let router = Self::builder(Profile::default())
            .build()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        router.serve(SocketAddr::from(([127, 0, 0, 1], 0))).await
    }

    /// Serves this router on `addr` in a background task.
    ///
    /// # Errors
    ///
    /// I/O errors from binding the listener.
    // cancel-safe: dropping the future before the bind completes leaves nothing running.
    #[inline]
    pub async fn serve(self, addr: SocketAddr) -> io::Result<(SocketAddr, Handle)> {
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        Ok((local, self.serve_on(listener, ())))
    }

    /// Serves this router on a Unix socket in a fresh private temporary directory, for
    /// tests under a paused tokio clock, and returns a loopback TCP address for the router
    /// profile's URL, the socket's path and the handle.
    ///
    /// The client dials the socket for that address through
    /// `kcc_rci::OutboundPolicy::with_local_socket` (or the registry's hook of the same
    /// name). Unix sockets deliver within the sender's write, so a paused clock cannot
    /// jump over a reply that is written but not yet readable, as it can over loopback TCP
    /// on macOS.
    ///
    /// The TCP address still answers: a relay passes every connection on to the socket and
    /// delays each chunk by 2 ms. That delay is a deliberate network fault of the fake, not
    /// a wait: it makes a paused-clock client that bypasses the socket fail on Linux as it
    /// would on macOS. Never remove it to make a test pass.
    ///
    /// Must be called inside a tokio runtime. Stopping or dropping the handle stops both
    /// listeners and removes the directory.
    ///
    /// # Errors
    ///
    /// I/O errors from creating the directory or binding either listener, or an
    /// [`io::ErrorKind::Other`] error outside a tokio runtime.
    #[cfg(unix)]
    #[inline]
    pub fn serve_local(self) -> io::Result<(SocketAddr, PathBuf, Handle)> {
        drop(runtime::Handle::try_current().map_err(io::Error::other)?);
        let (listener, transport) = local_socket::Transport::bind()?;
        let (address, socket) = (transport.address(), transport.socket());
        Ok((address, socket, self.serve_on(listener, transport)))
    }

    /// Serves this router on `listener` with the management-outage fault until the
    /// handle stops it, then drops `transport`.
    fn serve_on<L, T>(self, listener: L, transport: T) -> Handle
    where
        L: AxumListener,
        L::Addr: fmt::Debug,
        T: Send + 'static,
    {
        let (stop, stopped) = oneshot::channel::<()>();
        let shared = Arc::clone(&self.shared);
        let app = self.router();
        let task = tokio::spawn(async move {
            let served = axum::serve(
                connection_fault::Listener::new(listener, self.shared.connection_lost()),
                app.into_make_service_with_connect_info::<connection_fault::Wire>(),
            )
            .with_graceful_shutdown(async move {
                match stopped.await {
                    Ok(()) | Err(_) => {}
                }
            })
            .await;
            drop(transport);
            served
        });
        Handle {
            router: Some(shared),
            stop,
            task,
        }
    }

    /// The axum router, for in-process requests without a socket.
    #[inline]
    pub fn router(&self) -> axum::Router {
        server::router(Arc::clone(&self.shared))
    }

    /// The session cookie name, random per instance.
    #[inline]
    #[must_use]
    pub fn cookie_name(&self) -> &str {
        self.shared.cookie_name()
    }

    /// The authentication realm.
    #[inline]
    #[must_use]
    pub fn realm(&self) -> &str {
        self.shared.realm()
    }

    /// A snapshot of the settings tree.
    #[inline]
    #[must_use]
    pub fn settings(&self) -> Value {
        self.shared.settings()
    }

    /// Returns the number of background processes stopped through DELETE.
    #[inline]
    #[must_use]
    pub fn stopped_processes(&self) -> u64 {
        self.shared.stopped_processes()
    }

    /// Returns the number of HTTP requests observed by this router.
    #[inline]
    #[must_use]
    pub fn request_count(&self) -> u64 {
        self.shared.request_count()
    }

    /// Inserts or replaces one router log record for subsequent snapshot or stream reads.
    #[inline]
    pub fn insert_log(&self, id: u64, record: Value) {
        self.shared.insert_log(id, record);
    }

    /// Returns the number of background `show log` streams started.
    #[inline]
    #[must_use]
    pub fn log_streams(&self) -> u64 {
        self.shared.log_streams()
    }
}

/// A running server; dropping it also stops the server.
#[derive(Debug)]
#[must_use = "dropping the handle stops the server"]
pub struct Handle {
    /// Main-router state; isolated authentication fixtures have none.
    router: Option<Arc<Shared>>,
    /// Signals graceful shutdown.
    stop: oneshot::Sender<()>,
    /// The serving task.
    task: JoinHandle<io::Result<()>>,
}

impl Handle {
    /// The period of the simulated fail-safe mode; `None` while it is off.
    #[inline]
    #[must_use]
    pub fn fail_safe_setting(&self) -> Option<u64> {
        self.router.as_ref()?.fail_safe_setting()
    }

    /// Whether the fail-safe mode is on or a scheduled reboot is pending.
    #[inline]
    #[must_use]
    pub fn recovery_armed(&self) -> bool {
        self.router
            .as_ref()
            .is_some_and(|shared| shared.recovery_armed())
    }
    /// Returns peak simultaneous HTTP handlers, including injected latency and authentication.
    #[inline]
    #[must_use]
    pub fn max_concurrent(&self) -> usize {
        self.router
            .as_ref()
            .map_or(0, |shared| shared.max_concurrent())
    }

    /// Returns the number of HTTP requests observed by this router.
    #[inline]
    #[must_use]
    pub fn request_count(&self) -> u64 {
        self.router
            .as_ref()
            .map_or(0, |shared| shared.request_count())
    }

    /// Inserts or replaces one router log record for subsequent snapshot or stream reads.
    #[inline]
    pub fn insert_log(&self, id: u64, record: Value) {
        if let Some(shared) = &self.router {
            shared.insert_log(id, record);
        }
    }

    /// Seeds [`entware_install::stale_records`]: router log records older than any line of
    /// the next Entware install, among them a stale success line and a stale installer error.
    #[inline]
    pub fn seed_stale_entware_log(&self) {
        for (id, record) in entware_install::stale_records() {
            self.insert_log(id, record);
        }
    }

    /// Returns the number of background `show log` streams started.
    #[inline]
    #[must_use]
    pub fn log_streams(&self) -> u64 {
        self.router
            .as_ref()
            .map_or(0, |shared| shared.log_streams())
    }

    /// Holds every request that reaches this router from now on, unanswered, until the
    /// returned [`stall::Stall`] is dropped.
    #[inline]
    pub fn stall(&self) -> stall::Stall {
        stall::Stall::new(self.router.as_ref().map(|shared| shared.gate()))
    }

    /// Returns sanitized metadata for every request observed by the server.
    #[inline]
    #[must_use]
    pub fn request_log(&self) -> Vec<RequestRecord> {
        self.router
            .as_ref()
            .map_or_else(Vec::new, |shared| shared.request_log())
    }

    /// Resolves once at least `at_least` requests used `method` on `path`, without polling.
    ///
    /// Callers bound the wait with their own timeout.
    // cancel-safe: only observes the request log.
    #[inline]
    pub async fn wait_for_requests(&self, method: &str, path: &str, at_least: usize) {
        if let Some(shared) = &self.router {
            shared.wait_for_requests(method, path, at_least).await;
        }
    }

    /// Returns a snapshot of the independent JSON settings tree.
    #[inline]
    #[must_use]
    pub fn settings_snapshot(&self) -> Value {
        self.router
            .as_ref()
            .map_or_else(|| Value::Object(Map::new()), |shared| shared.settings())
    }

    /// Applies the configuration line `line` directly, as test setup: no request is logged
    /// and no fault applies. Returns whether the simulator accepted the line.
    #[inline]
    #[must_use]
    pub fn configure(&self, line: &str) -> bool {
        self.router
            .as_ref()
            .is_some_and(|shared| shared.configure(line))
    }

    /// Plants a restored configuration backup in `state` (`system backup commit` or `reset`
    /// then ends it), as test setup.
    #[inline]
    pub fn restore_backup(&self, state: &str) {
        if let Some(shared) = &self.router {
            shared.restore_backup(state);
        }
    }

    /// Plants the file `path` (`Media0:/dir/name`) holding `text` in the simulated file
    /// system, with its directories, as test setup.
    #[inline]
    pub fn plant_file(&self, path: &str, text: &str) {
        if let Some(shared) = &self.router {
            shared.plant_file(path, text);
        }
    }

    /// The text of the simulated file `path`; none when it is not a file.
    #[inline]
    #[must_use]
    pub fn file_text(&self, path: &str) -> Option<String> {
        let shared = self.router.as_ref()?;
        shared.file_text(path)
    }

    /// Whether the simulated file system holds a file or a directory `path`.
    #[inline]
    #[must_use]
    pub fn file_listed(&self, path: &str) -> bool {
        self.router
            .as_ref()
            .is_some_and(|shared| shared.file_listed(path))
    }

    /// Returns canonical running configuration text.
    #[inline]
    #[must_use]
    pub fn running_config_text(&self) -> String {
        self.router
            .as_ref()
            .map_or_else(String::new, |shared| shared.config_text(false))
    }

    /// Returns canonical startup configuration text.
    #[inline]
    #[must_use]
    pub fn startup_config_text(&self) -> String {
        self.router
            .as_ref()
            .map_or_else(String::new, |shared| shared.config_text(true))
    }

    /// Stops the server and waits for it to finish.
    ///
    /// # Errors
    ///
    /// The server's I/O error, or an [`io::ErrorKind::Other`] error if the task panicked.
    // NOT cancel-safe: if dropped after the stop signal, the server still shuts down but
    // its result is lost.
    #[inline]
    pub async fn shutdown(self) -> io::Result<()> {
        match self.stop.send(()) {
            Ok(()) | Err(()) => {}
        }
        self.task.await.map_err(io::Error::other)?
    }
}
