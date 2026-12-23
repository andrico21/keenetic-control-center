//! `catalog from-router`: merge the router's own command tree into one committed firmware
//! catalog.
//!
//! The manuals stay the base: their commands keep every field and only gain `source`. The
//! router adds the commands no manual documents (`source: router`, seen on one model), marks
//! the ones its `help` does not list (`hidden`) and the manual ones it lacks (`absent_on`).
//! The shards hold structure only: keyword paths, argument names and types, no router text
//! ([`descriptions`] keeps that apart).

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod committed_tests;
pub(crate) mod descriptions;
mod draft;
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod fixtures;
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod hostile_tests;
mod hint;
mod input;
mod observed;
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod run_tests;
mod select;
mod shards;
#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests;

use alloc::collections::{BTreeMap, BTreeSet};
use std::{io, path::Path};

use serde::Deserialize;

use self::{
    hint::Evidence,
    input::Document,
    observed::{Applied, Observed},
    select::Context,
};
use super::{Command, CommandKind, command_error, provenance::Source, read_text};
use crate::{Verdict, failure::GateError};

/// The router-observation files `catalog from-router` reads.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Inputs<'paths> {
    /// The command tree `kcc-capture --complete` wrote.
    pub tree: &'paths Path,
    /// Exact-path probes of unlisted commands (path to a record with a `status`).
    pub probes: Option<&'paths Path>,
    /// Hardware model the tree was crawled on; the tree's own `meta.model` otherwise.
    pub model: Option<&'paths str>,
}

/// The part of `catalog/overlay.toml` the merge reads: the RCI-layer nodes and the `show`
/// paths that act.
#[derive(Debug, Deserialize)]
struct Overlay {
    /// `[[rci_layer]]` tables.
    #[serde(default)]
    rci_layer: Vec<Listed>,
    /// `[[action_show]]` tables.
    #[serde(default)]
    action_show: Vec<Listed>,
}

/// One overlay table of paths; its reason is documentation.
#[derive(Debug, Deserialize)]
struct Listed {
    /// The paths the table names.
    paths: Vec<String>,
}

/// The firmware lines a router has been crawled for.
const LINES: [&str; 2] = ["5.1", "5.2"];

/// Merges a router tree into the committed catalog of `version`; running it again on the
/// same inputs changes nothing, and the router's earlier contribution is recomputed, never
/// accumulated.
///
/// # Errors
///
/// Returns a [`GateError`] for an unsupported version, an unreadable or malformed input,
/// a missing model, or an output error.
pub(crate) fn run<W>(
    root: &Path,
    version: &str,
    inputs: &Inputs<'_>,
    out: &mut W,
) -> Result<Verdict, GateError>
where
    W: io::Write,
{
    if !LINES.contains(&version) {
        return Err(command_error(
            "catalog from-router",
            format!(
                "only the {} lines are observed on a router; got {version}",
                LINES.join(" and ")
            ),
        ));
    }
    let document = parse_input::<Document>(inputs.tree)?;
    let model = inputs
        .model
        .map(str::to_owned)
        .or_else(|| document.meta.model.clone())
        .ok_or_else(|| {
            command_error(
                "catalog from-router",
                "name the router model with --model".to_owned(),
            )
        })?;
    let loaded = shards::load(root, version)?;
    let mut commands = loaded.commands;
    commands.retain(|_, command| command.provenance.source != Source::Router);
    for command in commands.values_mut() {
        command.provenance.hidden = false;
        command.provenance.absent_on.clear();
    }
    let mut evidence = Evidence::default();
    for command in commands.values() {
        for (name, kind) in &command.arguments {
            evidence.learn(name, kind);
        }
    }
    let groups = input::groups(&document);
    let overlay = overlay(root)?;
    let rci_layer = listed(&overlay.rci_layer);
    let drafts = select::drafts(&Context {
        groups: &groups,
        manual: &commands,
        evidence: &evidence,
        rci_layer: &rci_layer,
    });
    for draft in drafts {
        drop(commands.insert(draft.path.clone(), draft.into_command(&model, version)));
    }
    let applied = match inputs.probes {
        Some(path) => parse_probes(path)?.apply(&mut commands, &model, version),
        None => Applied::default(),
    };
    for path in listed(&overlay.action_show) {
        if let Some(command) = commands.get_mut(&path)
            && command.provenance.source == Source::Router
        {
            command.kind = CommandKind::Action;
        }
    }
    let router = shards::summary(&commands, &model);
    writeln!(
        out,
        "catalog {version} from router {model}: {} router-only commands ({} with a synopsis), \
         {} hidden, {} manual commands absent; {} hidden show commands added without syntax, \
         {} hidden configuration commands left out",
        router.commands,
        router.synopses,
        router.hidden,
        router.absent,
        applied.added,
        applied.left_out.len(),
    )?;
    shards::save(root, version, &commands, &loaded.index, router)?;
    Ok(Verdict::Pass)
}

/// Keeps the router's contribution when the manual part is rebuilt: its commands, the
/// `hidden` and `absent_on` marks of the manual commands, and the model of the observation.
///
/// # Errors
///
/// Returns a read or parse error when committed shards exist but cannot be read.
pub(super) fn carry_over(
    root: &Path,
    version: &str,
    union: &mut BTreeMap<String, Command>,
) -> Result<Option<String>, GateError> {
    if !root
        .join("catalog")
        .join(version)
        .join("index.json")
        .is_file()
    {
        return Ok(None);
    }
    let previous = shards::load(root, version)?;
    let Some(observed) = previous.index.router else {
        return Ok(None);
    };
    for (path, command) in previous.commands {
        match (command.provenance.source, union.get_mut(&path)) {
            (Source::Router, None) => drop(union.insert(path, command)),
            (Source::Manual, Some(fresh)) => {
                fresh.provenance.hidden = command.provenance.hidden;
                fresh.provenance.absent_on = command.provenance.absent_on;
            }
            (Source::Router, Some(_)) | (Source::Manual, None) | (Source::ReleaseNotes, _) => {}
        }
    }
    Ok(Some(observed.model))
}

/// Records the router observation of a rebuilt catalog in its index.
///
/// # Errors
///
/// Returns a read, parse or write error when the index is unusable.
pub(super) fn record(
    root: &Path,
    version: &str,
    union: &BTreeMap<String, Command>,
    model: &str,
) -> Result<(), GateError> {
    shards::record(root, version, shards::summary(union, model))
}

/// The overlay of `catalog/overlay.toml`.
///
/// It names the nodes the router lists that are not commands of the grammar
/// (`[[rci_layer]]`) and the `show` paths that act, which are actions and never reads
/// (`[[action_show]]`).
///
/// # Errors
///
/// A read or parse error of the overlay.
fn overlay(root: &Path) -> Result<Overlay, GateError> {
    let path = root.join("catalog").join("overlay.toml");
    toml::from_str(&read_text(&path)?).map_err(|source| GateError::Toml { path, source })
}

/// Every path of a list of overlay tables.
fn listed(tables: &[Listed]) -> BTreeSet<String> {
    tables
        .iter()
        .flat_map(|table| table.paths.iter().cloned())
        .collect()
}

/// Reads and parses one JSON input.
///
/// # Errors
///
/// A read error, or a parse error naming the file.
fn parse_input<T>(path: &Path) -> Result<T, GateError>
where
    T: for<'de> Deserialize<'de>,
{
    serde_json::from_str(&read_text(path)?).map_err(|source| {
        command_error(
            "catalog from-router",
            format!("{}: {source}", path.display()),
        )
    })
}

/// Reads a probe file.
///
/// # Errors
///
/// A read error, or a parse error naming the file.
fn parse_probes(path: &Path) -> Result<Observed, GateError> {
    Observed::parse(&read_text(path)?).map_err(|source| {
        command_error(
            "catalog from-router",
            format!("{}: {source}", path.display()),
        )
    })
}
