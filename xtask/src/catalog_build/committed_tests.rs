//! Hermetic guards over the committed `catalog/<version>/*.json` shards.
//!
//! They need no `catalog/.cache`: the cache-backed tests in `tests.rs` protect the parser,
//! these protect the generated data every build ships.

use alloc::collections::BTreeSet;
use core::error::Error;
use std::{fs, path::Path};

use serde_json::Value;

use super::{
    DESCRIPTIONS_FILE,
    expected::{keyword_problems, spot_problems, typing_problems},
    is_shard,
    router::descriptions::NOTICE,
};

/// Committed catalog versions.
const VERSIONS: [&str; 4] = ["4.3", "5.0", "5.1", "5.2"];
/// Versions whose manuals document every keyword literal in `KEYWORD_LITERALS`
/// (`user tag manager` appears in 5.0).
const KEYWORD_VERSIONS: [&str; 3] = ["5.0", "5.1", "5.2"];
/// Copyright boundary: no stored string may carry more than this many words.
const MAX_WORDS: usize = 12;

/// Returns the repository root.
fn root() -> Result<&'static Path, Box<dyn Error>> {
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("xtask manifest has no parent")?)
}

/// Loads every committed command of one version.
fn commands(version: &str) -> Result<Vec<Value>, Box<dyn Error>> {
    let mut commands = Vec::new();
    for entry in fs::read_dir(root()?.join("catalog").join(version))? {
        let path = entry?.path();
        if !is_shard(&path) {
            continue;
        }
        let shard: Value = serde_json::from_str(&fs::read_to_string(&path)?)?;
        let Some(Value::Array(shard_commands)) = shard.get("commands").cloned() else {
            return Err(format!("{} has no commands array", path.display()).into());
        };
        commands.extend(shard_commands);
    }
    if commands.is_empty() {
        return Err(format!("catalog {version} has no committed commands").into());
    }
    Ok(commands)
}

/// Collects every string value nested in `value`.
fn strings<'value>(value: &'value Value, out: &mut Vec<&'value str>) {
    match value {
        Value::String(text) => out.push(text),
        Value::Array(items) => items.iter().for_each(|item| strings(item, out)),
        Value::Object(map) => map.values().for_each(|item| strings(item, out)),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[test]
fn committed_keyword_arguments_retain_documented_literals() -> Result<(), Box<dyn Error>> {
    for version in KEYWORD_VERSIONS {
        let problems = keyword_problems(&commands(version)?);
        assert!(problems.is_empty(), "catalog {version}: {problems:#?}");
    }
    Ok(())
}

#[test]
fn committed_ambiguous_arguments_use_semantic_types() -> Result<(), Box<dyn Error>> {
    for version in VERSIONS {
        let problems = typing_problems(&commands(version)?);
        assert!(problems.is_empty(), "catalog {version}: {problems:#?}");
    }
    Ok(())
}

#[test]
fn committed_spot_checks_hold() -> Result<(), Box<dyn Error>> {
    for version in VERSIONS {
        let problems = spot_problems(&commands(version)?);
        assert!(problems.is_empty(), "catalog {version}: {problems:#?}");
    }
    Ok(())
}

#[test]
fn committed_index_meets_the_synopsis_gate() -> Result<(), Box<dyn Error>> {
    for version in VERSIONS {
        let path = root()?.join("catalog").join(version).join("index.json");
        let index: Value = serde_json::from_str(&fs::read_to_string(path)?)?;
        let count = |name: &str| index.get(name).and_then(Value::as_u64).unwrap_or(0);
        let (leaves, synopses) = (count("reference_leaf_count"), count("synopsis_count"));
        assert!(leaves > 0, "catalog {version}: no reference leaves");
        assert!(
            synopses.saturating_mul(100) >= leaves.saturating_mul(98),
            "catalog {version}: 98% synopsis gate ({synopses}/{leaves})"
        );
    }
    Ok(())
}

#[test]
fn committed_strings_stay_under_the_copyright_cap() -> Result<(), Box<dyn Error>> {
    for version in VERSIONS {
        let commands = Value::Array(commands(version)?);
        let mut texts = Vec::new();
        strings(&commands, &mut texts);
        let long: Vec<&str> = texts
            .into_iter()
            .filter(|text| text.split_whitespace().count() > MAX_WORDS)
            .collect();
        assert!(
            long.is_empty(),
            "catalog {version}: prose-length strings {long:#?}"
        );
    }
    Ok(())
}

/// Todo 43 A1b: the committed descriptions match the catalog.
///
/// A line's descriptions carry the header naming whose text they are, name
/// only keyword paths of that line's commands, and stay within the 12-word cap (which also
/// keeps any run of 13 words of a manual out of them); the shards carry none.
#[test]
fn committed_descriptions_match_the_catalog() -> Result<(), Box<dyn Error>> {
    for version in VERSIONS {
        let commands = commands(version)?;
        assert!(
            commands
                .iter()
                .all(|command| command.get("description").is_none()),
            "catalog {version}: the structure shards are description-free"
        );
        let path = root()?
            .join("catalog")
            .join(version)
            .join(DESCRIPTIONS_FILE);
        if !path.is_file() {
            continue;
        }
        let file: Value = serde_json::from_str(&fs::read_to_string(path)?)?;
        assert_eq!(
            file.get("notice").and_then(Value::as_str),
            Some(NOTICE),
            "catalog {version}"
        );
        let mut paths = BTreeSet::new();
        for command in &commands {
            let words = command
                .get("path")
                .and_then(Value::as_str)
                .ok_or("a command has a path")?
                .split(' ')
                .collect::<Vec<_>>();
            paths.extend((1..=words.len()).filter_map(|end| words.get(..end).map(|w| w.join(" "))));
        }
        let texts = file
            .get("descriptions")
            .and_then(Value::as_object)
            .ok_or("descriptions")?;
        let problems = texts
            .iter()
            .filter(|(keywords, text)| {
                let words = text
                    .as_str()
                    .map_or(0, |plain| plain.split_whitespace().count());
                !paths.contains(*keywords) || words == 0 || words > MAX_WORDS
            })
            .collect::<Vec<_>>();
        assert!(problems.is_empty(), "catalog {version}: {problems:#?}");
    }
    Ok(())
}
