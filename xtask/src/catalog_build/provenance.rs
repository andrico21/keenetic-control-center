//! Where a catalog command came from, and what the router's own command tree showed of it.
//! Structural facts only: no manual or router description text is stored.

use alloc::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Where a command entered the catalog.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Source {
    /// Documented by the official manuals (every command before `catalog from-router`).
    #[default]
    Manual,
    /// Known only from the router's own `help` tree, never from a manual.
    Router,
    /// Named in the firmware release notes and not in a manual yet
    /// (`catalog/synopsis-errata.json`).
    #[serde(rename = "release-notes")]
    ReleaseNotes,
}

/// Provenance members flattened into a command record. A manual command that the router
/// neither hides nor lacks carries only `source`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct Provenance {
    /// Where the command entered the catalog.
    #[serde(default)]
    pub source: Source,
    /// The router answers the command but its `help` does not list it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub hidden: bool,
    /// Router models probed to lack the command (a catalog is per firmware line, not per
    /// hardware, so the command stays).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub absent_on: BTreeSet<String>,
    /// The router's `help` marks the bare keyword path as an executable line.
    #[serde(default, skip_serializing_if = "is_false")]
    pub executable: bool,
    /// Whether a `no` form exists was not established: `prefix_no` is `false` because it is
    /// unknown, not because the router refuses it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub prefix_no_unknown: bool,
}

/// Skips a `false` flag when serializing.
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes the field by reference"
)]
const fn is_false(flag: &bool) -> bool {
    !*flag
}

/// The router observation recorded in a version's `index.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct RouterIndex {
    /// Hardware model the tree was crawled on.
    pub model: String,
    /// Commands known only from the router.
    pub commands: usize,
    /// Router-only commands with a parsed synopsis.
    pub synopses: usize,
    /// Commands (either source) the router answers but its `help` does not list.
    pub hidden: usize,
    /// Manual commands the router lacks.
    pub absent: usize,
}
