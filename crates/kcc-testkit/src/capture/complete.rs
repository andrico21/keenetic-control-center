//! `kcc-capture --complete`: the router's command tree through its own `help` completion.
//!
//! The crawl walks the tree breadth-first, one `POST /rci/ [{"help": ["<line>"]}]` per
//! node and nothing else: `help` only completes and describes syntax, it never runs a line.
//! It keeps to two requests per second against a real router, stops at the first status
//! other than 200, answer of another shape or answer larger than a router's, caps the
//! nodes, the depth and the queue, and writes an owner-only checkpoint it resumes from. The
//! tree it writes holds keyword paths, argument placeholders, syntax hints and executable
//! flags: no router description and no value.
//! The `no` subtree is not walked (a `no` form belongs to its command).

pub mod gate;
pub mod pace;
mod store;
mod walk;
pub(in crate::capture) mod wire;

use core::{error::Error, fmt, net::IpAddr};
use std::{io, path::Path};

use kcc_rci::{
    RciError,
    engine::{RciBody, RciClient},
};

use self::{
    pace::{Pace, Throttle},
    store::{Node, State},
    walk::{MAX_WORDS, next_lines},
    wire::{decode, is_safe_line, request},
};

/// Most lines the crawl keeps waiting for an answer. A real router's whole tree is about
/// 3,600 nodes; a router that queues more than this is not describing a command tree.
const MAX_QUEUE: usize = 10_000;

/// Why a crawl stopped before the tree was complete or could not start.
#[derive(Debug)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "callers import the error by name next to other crates' errors"
)]
pub enum CompleteError {
    /// A router request failed, or the router answered with another status than 200.
    Rci(RciError),
    /// The answer was not the shape `help` answers in; the crawl stopped and kept the
    /// checkpoint.
    UnexpectedShape,
    /// An answer, or the lines it queued, was larger than any router's tree is; the crawl
    /// stopped and kept the checkpoint.
    TooLarge,
    /// A checkpoint or output file could not be read or written.
    Io(io::Error),
    /// The checkpoint file is not one of this tool's.
    BadCheckpoint,
    /// The loopback pace was asked for a router that is not on loopback.
    PaceRefused,
}

impl fmt::Display for CompleteError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rci(error) => write!(f, "the router did not answer a help query: {error}"),
            Self::UnexpectedShape => {
                f.write_str("a help answer had an unexpected shape; the crawl stopped")
            }
            Self::TooLarge => {
                f.write_str("a help answer was larger than a router's; the crawl stopped")
            }
            Self::Io(error) => write!(f, "cannot read or write a crawl file: {error}"),
            Self::BadCheckpoint => f.write_str("the checkpoint file is not a crawl checkpoint"),
            Self::PaceRefused => {
                f.write_str("the unthrottled pace is for a router on loopback only")
            }
        }
    }
}

impl Error for CompleteError {
    #[inline]
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Rci(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::UnexpectedShape | Self::TooLarge | Self::BadCheckpoint | Self::PaceRefused => {
                None
            }
        }
    }
}

impl From<RciError> for CompleteError {
    #[inline]
    fn from(error: RciError) -> Self {
        Self::Rci(error)
    }
}

impl From<io::Error> for CompleteError {
    #[inline]
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// What a crawl is allowed to do and where it writes.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Options<'run> {
    /// The owner-only checkpoint; an existing one is resumed.
    pub checkpoint: &'run Path,
    /// The value-free tree written when the crawl ends, complete or capped.
    pub tree: &'run Path,
    /// Hardware model recorded in the tree.
    pub model: &'run str,
    /// Firmware title recorded in the tree.
    pub firmware: &'run str,
    /// Most nodes the crawl answers in one run before it stops.
    pub max_nodes: usize,
    /// Longest line, in words, the crawl asks about.
    pub max_depth: usize,
    /// How fast to ask.
    pub pace: Pace,
}

impl<'run> Options<'run> {
    /// Options with the default caps (6000 nodes, 14 words) at the polite pace.
    #[inline]
    #[must_use]
    pub const fn new(
        checkpoint: &'run Path,
        tree: &'run Path,
        model: &'run str,
        firmware: &'run str,
    ) -> Self {
        Self {
            checkpoint,
            tree,
            model,
            firmware,
            max_nodes: 6000,
            max_depth: MAX_WORDS,
            pace: Pace::Polite,
        }
    }
}

/// How a crawl ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Summary {
    /// Requests sent, across resumed runs.
    pub requests: usize,
    /// Nodes in the tree.
    pub nodes: usize,
    /// The queue ran empty: the tree is complete. Otherwise the node cap stopped the run
    /// and the checkpoint resumes it.
    pub complete: bool,
}

/// Walks the command tree of the router `client` is signed in to and writes the tree.
///
/// The caller has admitted the router: a `test_device` profile ([`gate::admit`]) and an allowed
/// serial ([`super::verify_serial`]).
///
/// # Errors
///
/// A [`CompleteError`]; after any of them the checkpoint holds every answered node and the
/// line that failed, so the same call resumes.
// NOT cancel-safe: a cancelled crawl leaves its last answers out of the checkpoint (a
// resumed crawl asks them again; `help` changes nothing on the router).
#[inline]
pub async fn crawl(client: &RciClient, options: &Options<'_>) -> Result<Summary, CompleteError> {
    if options.pace == Pace::Loopback {
        let pinned = client.pinned_addresses().collect::<Vec<_>>();
        if pinned.is_empty() || !pinned.iter().all(IpAddr::is_loopback) {
            return Err(CompleteError::PaceRefused);
        }
    }
    let mut state = State::load(options.checkpoint)?;
    let mut throttle = Throttle::new(options.pace);
    let outcome = ask_all(client, options, &mut state, &mut throttle).await;
    state.save(options.checkpoint)?;
    let complete = outcome?;
    state.write_tree(options.tree, options.model, options.firmware)?;
    Ok(Summary {
        requests: state.requests,
        nodes: state.nodes.len(),
        complete,
    })
}

/// Asks the queued lines until the queue is empty (`true`) or the node cap is reached.
///
/// # Errors
///
/// The [`CompleteError`] that stopped the walk; the line that failed is back at the head of
/// the queue.
// NOT cancel-safe: see [`crawl`].
async fn ask_all(
    client: &RciClient,
    options: &Options<'_>,
    state: &mut State,
    throttle: &mut Throttle,
) -> Result<bool, CompleteError> {
    let mut saved = state.requests;
    while let Some(pending) = state.queue.pop_front() {
        let key = pending
            .iter()
            .map(|piece| piece.label.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        if state.nodes.contains_key(&key) {
            continue;
        }
        if state.nodes.len() >= options.max_nodes {
            state.queue.push_front(pending);
            return Ok(false);
        }
        let words = pending
            .iter()
            .map(|piece| piece.word.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let query = if words.is_empty() {
            words
        } else {
            format!("{words} ")
        };
        if !is_safe_line(&query) {
            continue;
        }
        throttle.wait().await;
        let answered = match client.post_root_exact(&request(&query)).await {
            Ok(RciBody::Json(response)) => decode(&response.value),
            Ok(RciBody::Text(_) | _) => Err(CompleteError::UnexpectedShape),
            Err(error) => Err(error.into()),
        };
        let reply = match answered {
            Ok(reply) => reply,
            Err(error) => {
                state.queue.push_front(pending);
                return Err(error);
            }
        };
        let more = next_lines(&pending, &reply)
            .into_iter()
            .filter(|next| next.len() <= options.max_depth)
            .collect::<Vec<_>>();
        if state.queue.len().saturating_add(more.len()) > MAX_QUEUE {
            state.queue.push_front(pending);
            return Err(CompleteError::TooLarge);
        }
        state.requests = state.requests.saturating_add(1);
        state.queue.extend(more);
        drop(state.nodes.insert(key, Node::of(pending.len(), &reply)));
        if state.requests.saturating_sub(saved) >= 50 {
            state.save(options.checkpoint)?;
            saved = state.requests;
        }
    }
    Ok(true)
}
