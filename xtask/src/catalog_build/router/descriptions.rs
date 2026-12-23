//! `catalog descriptions`: the router's one-line description of each command, kept apart
//! from the structure shards.
//!
//! The text is Keenetic's own, read from the router's `help` completion. It is stored only for
//! keyword paths the committed catalog of the line already has, in
//! `catalog/<version>/descriptions.json`, each capped at the catalog's 12-word string limit.

use alloc::collections::{BTreeMap, BTreeSet};
use std::{io, path::Path};

use serde::Serialize;

use super::{
    input::{self, Document},
    parse_input, shards,
};
use crate::{
    Verdict,
    catalog_build::{DESCRIPTIONS_FILE, command_error, enforce_size, write_generated, write_json},
    failure::GateError,
};

/// The header of every descriptions file.
pub(crate) const NOTICE: &str = "The descriptions in this file are Keenetic's own text, read from \
     the router's `help` completion. Copyright (c) Keenetic Limited. kcc only shows them.";

/// Most words a stored description keeps.
const MAX_WORDS: usize = 12;

/// The file as written.
#[derive(Debug, Serialize)]
struct Descriptions {
    /// Whose text the file holds.
    notice: &'static str,
    /// Keyword path to the router's description of its last word.
    descriptions: BTreeMap<String, String>,
}

/// Writes the descriptions of `version` from a router command tree whose nodes give their
/// child keywords with the router's text.
///
/// # Errors
///
/// Returns a [`GateError`] for an unreadable or malformed input, a tree that describes no
/// command of the catalog, or an output error.
pub(crate) fn run<W>(
    root: &Path,
    version: &str,
    tree: &Path,
    out: &mut W,
) -> Result<Verdict, GateError>
where
    W: io::Write,
{
    let document = parse_input::<Document>(tree)?;
    let mut paths = BTreeSet::new();
    for path in shards::load(root, version)?.commands.keys() {
        let words = path.split(' ').collect::<Vec<_>>();
        paths.extend((1..=words.len()).filter_map(|end| words.get(..end).map(|w| w.join(" "))));
    }
    let mut descriptions = BTreeMap::new();
    for (path, text) in input::descriptions(&document) {
        let capped = text
            .split_whitespace()
            .take(MAX_WORDS)
            .collect::<Vec<_>>()
            .join(" ");
        if !capped.is_empty() && paths.contains(&path) {
            let _kept: &mut String = descriptions.entry(path).or_insert(capped);
        }
    }
    if descriptions.is_empty() {
        return Err(command_error(
            "catalog descriptions",
            format!(
                "{} describes no command of catalog {version}",
                tree.display()
            ),
        ));
    }
    writeln!(
        out,
        "catalog {version}: {} of {} keyword paths described",
        descriptions.len(),
        paths.len()
    )?;
    let path = root.join("catalog").join(version).join(DESCRIPTIONS_FILE);
    write_json(
        &path,
        &Descriptions {
            notice: NOTICE,
            descriptions,
        },
    )?;
    enforce_size(&path)?;
    write_generated(root)?;
    Ok(Verdict::Pass)
}
