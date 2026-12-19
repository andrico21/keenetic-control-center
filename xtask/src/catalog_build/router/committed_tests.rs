//! Hermetic guards over the committed `catalog/<version>` shards: what the router merge
//! may and may not have put there (todo 43). No cache and no router are needed.

use core::error::Error;
use std::{fs, path::Path};

use super::{hint::is_secret_name, shards};
use crate::catalog_build::{Command, CommandKind, Grammar, ValueType, provenance::Source};

/// Minimum share of listed router-only commands whose router hint became a synopsis.
///
/// Router hints are the router's own syntax text: the rest are elided (`...`), contradict
/// themselves between interface types or name a placeholder that is not a plain word, and
/// each of those carries the reason in `parse_warnings`. The manual gate stays at 98%.
const MIN_ROUTER_SYNOPSIS_PERCENT: usize = 90;

/// The repository root.
fn root() -> Result<&'static Path, Box<dyn Error>> {
    Ok(Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("xtask manifest has no parent")?)
}

/// The firmware lines whose catalog carries a router observation.
const OBSERVED: [&str; 2] = ["5.1", "5.2"];

/// The commands of the committed catalog of `version` that the router tree contributed.
fn router_commands(version: &str) -> Result<Vec<Command>, Box<dyn Error>> {
    Ok(shards::load(root()?, version)?
        .commands
        .into_values()
        .filter(|command| command.provenance.source == Source::Router)
        .collect())
}

/// Every argument name a grammar mentions.
fn argument_names(grammar: &Grammar, out: &mut Vec<String>) {
    match grammar {
        Grammar::Sequence(nodes) | Grammar::Alternative(nodes) => {
            for node in nodes {
                argument_names(node, out);
            }
        }
        Grammar::Optional(node) | Grammar::Group(node) => argument_names(node, out),
        Grammar::Argument(name) => out.push(name.clone()),
        Grammar::Keyword(_) => {}
    }
}

/// Todo 43: every committed command of every line names its source.
#[test]
fn every_committed_command_names_where_it_came_from() -> Result<(), Box<dyn Error>> {
    for version in ["4.3", "5.0", "5.1", "5.2"] {
        let loaded = shards::load(root()?, version)?;
        for directory_entry in fs::read_dir(root()?.join("catalog").join(version))? {
            let path = directory_entry?.path();
            if path.extension().is_none_or(|extension| extension != "json")
                || path.file_name().is_some_and(|name| name == "index.json")
            {
                continue;
            }
            let text = fs::read_to_string(&path)?;
            let sources = ["manual", "router", "release-notes"]
                .iter()
                .map(|source| text.matches(&format!("\"source\": \"{source}\"")).count())
                .fold(0_usize, usize::saturating_add);
            let commands = text.matches("\"path\": \"").count();
            assert_eq!(
                sources,
                commands,
                "{}: every command carries `source`",
                path.display()
            );
        }
        assert!(!loaded.commands.is_empty(), "{version} has commands");
    }
    Ok(())
}

/// Todo 43: a committed router-only command claims only what the router showed.
#[test]
fn router_commands_claim_only_what_the_router_showed() -> Result<(), Box<dyn Error>> {
    for version in OBSERVED {
        let loaded = shards::load(root()?, version)?;
        let model = loaded
            .index
            .router
            .as_ref()
            .map(|router| router.model.clone())
            .ok_or_else(|| format!("the {version} index records the router observation"))?;
        let commands = router_commands(version)?;
        assert!(!commands.is_empty(), "{version}: the router added commands");
        for command in commands {
            let path = &command.path;
            assert_eq!(command.page, 0, "{version} {path}: no manual page");
            assert!(
                command.source_url.is_empty(),
                "{version} {path}: no manual URL"
            );
            assert_eq!(
                command.since, version,
                "{version} {path}: observed on its own line"
            );
            assert!(
                matches!(command.kind, CommandKind::Show | CommandKind::Action),
                "{version} {path}: a router command is a read or an action, never claimed a setting"
            );
            assert!(
                !command.prefix_no,
                "{version} {path}: a `no` form is never assumed"
            );
            assert!(
                command.provenance.prefix_no_unknown,
                "{version} {path}: an unknown `no` form is recorded"
            );
            assert!(
                !command.change_settings,
                "{version} {path}: no setting is claimed"
            );
            assert_eq!(
                command
                    .models
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                [model.as_str()],
                "{version} {path}: seen on the crawled model only"
            );
            assert!(
                command.provenance.absent_on.is_empty(),
                "{version} {path}: absent_on marks manual commands"
            );
        }
    }
    Ok(())
}

/// Todo 43: every router-only synopsis argument is typed and every credential-named argument is a `Password`.
#[test]
fn every_router_argument_is_typed_and_every_secret_one_is_a_password() -> Result<(), Box<dyn Error>>
{
    for version in OBSERVED {
        for command in router_commands(version)? {
            let mut names = Vec::new();
            if let Some(synopsis) = &command.synopsis {
                argument_names(synopsis, &mut names);
            }
            for name in names {
                assert!(
                    command.arguments.contains_key(&name),
                    "{version} {}: argument {name} has no type",
                    command.path
                );
            }
            for (name, kind) in &command.arguments {
                assert_eq!(
                    is_secret_name(name),
                    matches!(kind, ValueType::Password),
                    "{version} {}: argument {name} is typed {kind:?}",
                    command.path
                );
            }
        }
    }
    Ok(())
}

/// Todo 43: at least 90% of the listed router-only commands have a synopsis; the others say why.
#[test]
fn router_synopsis_coverage_is_explicit() -> Result<(), Box<dyn Error>> {
    for version in OBSERVED {
        let commands = router_commands(version)?;
        let read = commands
            .iter()
            .filter(|command| !command.provenance.hidden)
            .collect::<Vec<_>>();
        let with = read
            .iter()
            .filter(|command| command.synopsis.is_some())
            .count();
        assert!(
            with.saturating_mul(100) >= read.len().saturating_mul(MIN_ROUTER_SYNOPSIS_PERCENT),
            "{version} router synopsis gate: {with}/{} listed router commands",
            read.len()
        );
        for command in &commands {
            assert!(
                command.synopsis.is_some() || !command.parse_warnings.is_empty(),
                "{version} {}: no synopsis and no reason",
                command.path
            );
        }
    }
    Ok(())
}

/// Todo 43: the index of each observed line counts what the shards hold.
#[test]
fn the_index_counts_what_the_shards_hold() -> Result<(), Box<dyn Error>> {
    for version in OBSERVED {
        let loaded = shards::load(root()?, version)?;
        let recorded = loaded
            .index
            .router
            .ok_or_else(|| format!("the {version} index records the router observation"))?;
        let counted = shards::summary(&loaded.commands, &recorded.model);
        assert_eq!(counted, recorded, "{version} index.json router counts");
        assert_eq!(
            loaded.index.command_count,
            loaded.commands.len(),
            "{version} command_count"
        );
    }
    Ok(())
}

/// Todo 43: the 4.3 and 5.0 lines carry no router marks.
#[test]
fn only_manual_commands_are_absent_and_the_marks_stay_off_other_lines() -> Result<(), Box<dyn Error>>
{
    for version in ["4.3", "5.0"] {
        for command in shards::load(root()?, version)?.commands.into_values() {
            assert!(
                command.provenance.source == Source::Manual
                    && !command.provenance.hidden
                    && command.provenance.absent_on.is_empty(),
                "{version}: {} carries router marks",
                command.path
            );
        }
    }
    Ok(())
}
