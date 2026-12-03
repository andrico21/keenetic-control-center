//! Reading the committed shards of one firmware line and writing them back.

use alloc::collections::BTreeMap;
use std::{fs, path::Path};

use serde::Deserialize;

use super::super::{
    Command, Index, command_error, enforce_size,
    provenance::{RouterIndex, Source},
    write_catalog, write_generated, write_json,
};
use crate::failure::GateError;

/// A shard file: only its commands matter, the rest is rebuilt on write.
#[derive(Debug, Deserialize)]
struct Shard {
    /// The commands of one top-level word.
    commands: Vec<Command>,
}

/// A firmware line as committed.
#[derive(Debug)]
pub(super) struct Loaded {
    /// Every command keyed by path.
    pub commands: BTreeMap<String, Command>,
    /// The index the shards were written with.
    pub index: Index,
}

/// Reads the index and every shard of `catalog/<version>`.
///
/// # Errors
///
/// Returns a read or parse error when the directory, a shard or the index is unusable.
pub(super) fn load(root: &Path, version: &str) -> Result<Loaded, GateError> {
    let directory = root.join("catalog").join(version);
    let index_path = directory.join("index.json");
    let index = parse::<Index>(&index_path)?;
    let entries = fs::read_dir(&directory).map_err(|source| GateError::Read {
        path: directory.clone(),
        source,
    })?;
    let mut commands = BTreeMap::new();
    for entry in entries {
        let path = entry
            .map_err(|source| GateError::Read {
                path: directory.clone(),
                source,
            })?
            .path();
        if path.extension().is_none_or(|extension| extension != "json") || path == index_path {
            continue;
        }
        for command in parse::<Shard>(&path)?.commands {
            drop(commands.insert(command.path.clone(), command));
        }
    }
    Ok(Loaded { commands, index })
}

/// Parses one JSON file.
///
/// # Errors
///
/// A read or parse error naming the file.
fn parse<T>(path: &Path) -> Result<T, GateError>
where
    T: for<'de> Deserialize<'de>,
{
    let text = fs::read_to_string(path).map_err(|source| GateError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_str(&text).map_err(|source| {
        command_error(
            "catalog from-router",
            format!("{}: {source}", path.display()),
        )
    })
}

/// The router observation of a catalog: counts over the commands.
pub(super) fn summary(commands: &BTreeMap<String, Command>, model: &str) -> RouterIndex {
    let router = commands
        .values()
        .filter(|command| command.provenance.source == Source::Router);
    RouterIndex {
        model: model.to_owned(),
        commands: router.clone().count(),
        synopses: router.filter(|command| command.synopsis.is_some()).count(),
        hidden: commands
            .values()
            .filter(|command| command.provenance.hidden)
            .count(),
        absent: commands
            .values()
            .filter(|command| !command.provenance.absent_on.is_empty())
            .count(),
    }
}

/// Writes the shards and the embedded file list, then records the router observation in
/// the index.
///
/// # Errors
///
/// Returns a write error when an output file cannot be written.
pub(super) fn save(
    root: &Path,
    version: &str,
    commands: &BTreeMap<String, Command>,
    previous: &Index,
    router: RouterIndex,
) -> Result<(), GateError> {
    drop(write_catalog(
        root,
        version,
        commands,
        &previous.source_sha256s,
        previous.reference_leaf_count,
        previous.synopsis_count,
        previous.synopsis_coverage_percent,
    )?);
    record(root, version, router)?;
    write_generated(root)
}

/// Records the router observation in an index that was just written without one.
///
/// # Errors
///
/// Returns a read, parse or write error when the index is unusable.
pub(super) fn record(root: &Path, version: &str, router: RouterIndex) -> Result<(), GateError> {
    let path = root.join("catalog").join(version).join("index.json");
    let mut index = parse::<Index>(&path)?;
    index.router = Some(router);
    write_json(&path, &index)?;
    enforce_size(&path)
}
