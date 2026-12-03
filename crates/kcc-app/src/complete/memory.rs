//! What the completer remembers: the router's answers, how often it was asked, and
//! which routers did not answer `help`.

extern crate alloc;

use alloc::{
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::{Level, Limits, Refusal};

/// Which answer: the router id, the catalog line of its firmware and the confirmed
/// command words the answer follows.
pub(super) type Key = (String, &'static str, String);

/// What a lookup found.
pub(super) enum Found {
    /// A fresh answer.
    Answer(Arc<Level>),
    /// The router did not answer `help` a moment ago: do not ask again yet.
    Silent,
    /// Nothing usable.
    Nothing,
}

/// The state behind one lock; nothing is awaited while it is held.
#[derive(Default)]
struct State {
    /// Answers with the second each was stored.
    levels: BTreeMap<Key, (Arc<Level>, u64)>,
    /// The seconds at which each router was asked, within the rate window.
    asked: BTreeMap<String, VecDeque<u64>>,
    /// The second until which a router (and firmware line) is not asked.
    silent: BTreeMap<(String, &'static str), u64>,
}

impl State {
    /// What the kept answers hold, about.
    fn bytes(&self) -> usize {
        self.levels.values().fold(0, |total, (level, _stored)| {
            total.saturating_add(level.size)
        })
    }

    /// Counts a request to `router` at `now` and whether `limits` allow it: the requests of
    /// the window before it are `limits.rate_requests` at most.
    fn admit(&mut self, router: &str, now: u64, limits: Limits) -> bool {
        let asked = self.asked.entry(router.to_owned()).or_default();
        while asked
            .front()
            .is_some_and(|second| now.saturating_sub(*second) >= limits.rate_window_seconds)
        {
            let _front: Option<u64> = asked.pop_front();
        }
        let free = asked.len() < limits.rate_requests;
        if free {
            asked.push_back(now);
        }
        free
    }
}

/// The cache, the rate limit and the silence of the routers that do not answer.
pub(super) struct Store {
    /// The bounds.
    limits: Limits,
    /// The state.
    state: Mutex<State>,
}

impl Store {
    /// An empty store bounded by `limits`.
    pub(super) fn new(limits: Limits) -> Self {
        Self {
            limits,
            state: Mutex::default(),
        }
    }

    /// The state, recovered if a holder panicked: it is only a cache.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What is known at `now` for `key`.
    pub(super) fn find(&self, key: &Key, now: u64) -> Found {
        let state = self.state();
        if state
            .silent
            .get(&(key.0.clone(), key.1))
            .is_some_and(|until| now < *until)
        {
            return Found::Silent;
        }
        state
            .levels
            .get(key)
            .filter(|(_level, stored)| now.saturating_sub(*stored) < self.limits.ttl_seconds)
            .map_or(Found::Nothing, |(level, _stored)| {
                Found::Answer(Arc::clone(level))
            })
    }

    /// Counts one request to `router` at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`Refusal::Limited`] when the router was asked as often as the rate
    /// allows within the window.
    pub(super) fn take_request(&self, router: &str, now: u64) -> Result<(), Refusal> {
        if self.state().admit(router, now, self.limits) {
            Ok(())
        } else {
            Err(Refusal::Limited)
        }
    }

    /// Keeps `level` for `key` and returns it; at the bound, in entries or in bytes, the
    /// stale answers go first, then the oldest. A level that alone is over the bytes is
    /// returned and not kept.
    pub(super) fn keep(&self, key: Key, level: Level, now: u64) -> Arc<Level> {
        let kept = Arc::new(level);
        let size = kept.size;
        if size > self.limits.bytes {
            return kept;
        }
        let mut state = self.state();
        drop(state.levels.remove(&key));
        if self.full(&state, size) {
            let ttl = self.limits.ttl_seconds;
            state
                .levels
                .retain(|_key, (_level, stored)| now.saturating_sub(*stored) < ttl);
        }
        while self.full(&state, size) {
            let Some(oldest) = state
                .levels
                .iter()
                .min_by_key(|(_key, (_level, stored))| *stored)
                .map(|(oldest, _entry)| oldest.clone())
            else {
                break;
            };
            drop(state.levels.remove(&oldest));
        }
        drop(state.levels.insert(key, (Arc::clone(&kept), now)));
        kept
    }

    /// Whether a level of `size` bytes does not fit beside the answers of `state`.
    fn full(&self, state: &State, size: usize) -> bool {
        state.levels.len() >= self.limits.entries
            || state.bytes().saturating_add(size) > self.limits.bytes
    }

    /// Stops asking `router` on `line` for the silence period from `now`.
    pub(super) fn silence(&self, router: &str, line: &'static str, now: u64) {
        let until = now.saturating_add(self.limits.silence_seconds);
        let _before: Option<u64> = self.state().silent.insert((router.to_owned(), line), until);
    }
}
