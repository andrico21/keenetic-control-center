//! Whether a router's running configuration is saved to its startup configuration.
//!
//! A real router's `show last-change` does not say: the two configuration files do. They
//! are the same when their commands are; the `!` lines (the header with its agent, time,
//! checksum and user, and the block separators) are not commands. The files hold secrets:
//! they are compared in memory and never logged or kept.

extern crate alloc;

use alloc::collections::BTreeMap;
use core::{str, time::Duration};
use std::sync::{Mutex, MutexGuard, PoisonError};

use kcc_config::config_text::{Ast, parse};
use kcc_rci::{ConfigKind, RciClient};
use secrecy::ExposeSecret as _;
use serde::Serialize;
use serde_json::Value;
use tokio::time::Instant;

/// How long a comparison is trusted while `show last-change` stays the same: a save made
/// outside this process changes no marker.
const COMPARED_FOR: Duration = Duration::from_secs(300);

/// How long a failed comparison is kept before the files are asked for again.
const UNKNOWN_FOR: Duration = Duration::from_secs(60);

/// Whether the running configuration is saved to startup.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SavedState {
    /// Both configurations hold the same commands: a reboot keeps everything.
    Saved,
    /// The router runs commands that a reboot undoes.
    Unsaved,
    /// The configurations could not be compared (the read failed or is not permitted).
    #[default]
    Unknown,
}

impl SavedState {
    /// Whether there are unsaved changes; `None` when that is unknown.
    #[inline]
    #[must_use]
    pub const fn unsaved(self) -> Option<bool> {
        match self {
            Self::Saved => Some(false),
            Self::Unsaved => Some(true),
            Self::Unknown => None,
        }
    }
}

/// Downloads both configurations of the router and compares them, without any cache.
// NOT cancel-safe: it may sign in first, and a sign-in dropped mid-way can leave an orphaned
// router session. Apart from that, only downloads configuration.
#[inline]
pub async fn read(client: &RciClient) -> SavedState {
    let Some(running) = commands(client, ConfigKind::Running).await else {
        return SavedState::Unknown;
    };
    let Some(startup) = commands(client, ConfigKind::Startup).await else {
        return SavedState::Unknown;
    };
    if running.nodes == startup.nodes {
        SavedState::Saved
    } else {
        SavedState::Unsaved
    }
}

/// The parsed configuration of `kind`; `None` when it cannot be read or holds no command.
// NOT cancel-safe: as `read`.
async fn commands(client: &RciClient, kind: ConfigKind) -> Option<Ast> {
    let bytes = client.download_config(kind).await.ok()?;
    let ast = parse(str::from_utf8(bytes.expose_secret()).ok()?).ok()?;
    (!ast.nodes.is_empty()).then_some(ast)
}

/// The members of `show last-change` that move with the running configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Marker {
    /// Running-configuration checksum.
    checksum: String,
    /// Time of the last change, when reported.
    date: Option<String>,
}

impl Marker {
    /// The marker of a `show last-change` answer; `None` without a checksum, which leaves
    /// nothing to cache by.
    fn of(last_change: &Value) -> Option<Self> {
        let text = |name| {
            last_change
                .get(name)
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        Some(Self {
            checksum: text("checksum")?,
            date: text("date"),
        })
    }
}

/// One cached comparison.
#[derive(Debug)]
struct Compared {
    /// The `show last-change` it was made under.
    marker: Marker,
    /// What it found.
    state: SavedState,
    /// When it was made.
    at: Instant,
}

/// The cache: comparisons by router id and login, and how often each router was forgotten.
#[derive(Debug, Default)]
struct Cache {
    /// A login that may not download the files must not answer for one that may.
    compared: BTreeMap<(String, String), Compared>,
    /// Bumped by every [`SavedStates::forget`], so a comparison it overtook is not kept.
    forgotten: BTreeMap<String, u64>,
}

/// The process's saved-state comparisons, so a poll downloads nothing while the router's
/// `show last-change` stays the same.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct SavedStates {
    /// The cache; never held across an await.
    cache: Mutex<Cache>,
}

impl SavedStates {
    /// The saved state of `router`, whose `show last-change` just answered `last_change`.
    // NOT cancel-safe: as `read`.
    #[inline]
    pub async fn check(&self, router: &str, client: &RciClient, last_change: &Value) -> SavedState {
        let key = (router.to_owned(), client.credentials().login);
        let marker = Marker::of(last_change);
        // A second round when a save or another write overtook the first comparison.
        for _ in 0..2_u8 {
            let generation = match self.cached(&key, marker.as_ref()) {
                Ok(state) => return state,
                Err(generation) => generation,
            };
            let state = read(client).await;
            if self.keep(&key, marker.clone(), state, generation) {
                return state;
            }
        }
        SavedState::Unknown
    }

    /// Drops what is known about `router`: after a save, or any change made through kcc.
    #[inline]
    pub fn forget(&self, router: &str) {
        let mut cache = self.lock();
        cache.compared.retain(|(id, _), _| id != router);
        let generation = cache.forgotten.entry(router.to_owned()).or_default();
        *generation = generation.wrapping_add(1);
        drop(cache);
    }

    /// The comparison still valid for `key` under `marker`, else how often the router has
    /// been forgotten.
    ///
    /// # Errors
    ///
    /// Returns that count when there is nothing to answer with.
    fn cached(
        &self,
        key: &(String, String),
        marker: Option<&Marker>,
    ) -> Result<SavedState, Option<u64>> {
        let cache = self.lock();
        let found = cache.compared.get(key).filter(|found| {
            Some(&found.marker) == marker && found.at.elapsed() < lifetime(found.state)
        });
        let answer = found.map_or_else(
            || Err(cache.forgotten.get(&key.0).copied()),
            |compared| Ok(compared.state),
        );
        drop(cache);
        answer
    }

    /// Keeps `state` unless the router was forgotten since `generation`, which `false`
    /// says.
    fn keep(
        &self,
        key: &(String, String),
        marker: Option<Marker>,
        state: SavedState,
        generation: Option<u64>,
    ) -> bool {
        let mut cache = self.lock();
        let current = cache.forgotten.get(&key.0).copied() == generation;
        if current && let Some(of) = marker {
            drop(cache.compared.insert(
                key.clone(),
                Compared {
                    marker: of,
                    state,
                    at: Instant::now(),
                },
            ));
        }
        drop(cache);
        current
    }

    /// The cache; every update leaves it consistent, so a poisoned lock is still usable.
    fn lock(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// How long a comparison with `state` is trusted.
const fn lifetime(state: SavedState) -> Duration {
    match state {
        SavedState::Saved | SavedState::Unsaved => COMPARED_FOR,
        SavedState::Unknown => UNKNOWN_FOR,
    }
}
