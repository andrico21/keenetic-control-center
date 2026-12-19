//! Committed corrections to the manuals' structural facts: untyped synopsis arguments,
//! synopsis errata, commands the manuals omit, and bare optional argument words.

use alloc::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;

use super::{
    Command, CommandKind, Grammar, Provenance, UntypedArgument, ValueType, command_error,
    parse_arguments, parse_synopsis, provenance::Source, read_text,
};
use crate::failure::GateError;

/// Every committed correction the parser applies.
#[derive(Debug, Default)]
pub(super) struct Corrections {
    /// Synopsis arguments intentionally left without a generated type.
    untyped: BTreeSet<UntypedArgument>,
    /// Synopsis errata and omitted commands, keyed by command path.
    errata: BTreeMap<String, Erratum>,
}

/// One entry of `catalog/synopsis-errata.json`. The `reason` member documents the entry
/// for reviewers and is not read here.
#[derive(Debug, Deserialize)]
struct Erratum {
    /// Full command path.
    path: String,
    /// Synopsis text in the manual's notation, replacing or supplying the manual's; absent
    /// for an erratum that only retypes arguments.
    #[serde(default)]
    synopsis: Option<String>,
    /// Argument types of a command the manuals omit; absent for a corrected synopsis.
    #[serde(default)]
    arguments: Option<BTreeMap<String, ValueType>>,
    /// Types that replace the manual's Value column for arguments of a documented command,
    /// where the manual's cell is not what the router's request carries.
    #[serde(default)]
    types: Option<BTreeMap<String, ValueType>>,
    /// The firmware lines whose manuals document the command; every line when absent. The
    /// build of another line does not look for the command.
    #[serde(default)]
    versions: Option<Vec<String>>,
    /// Where the omitted command is known from: the manuals' own examples by default, or
    /// the firmware release notes for a command no manual documents yet.
    #[serde(default)]
    source: Source,
    /// The kind of an omitted command; a setting when absent. A show or an action has no
    /// `no` form and changes no setting.
    #[serde(default = "default_kind")]
    kind: CommandKind,
}

impl Erratum {
    /// Whether the build of `version` applies this erratum.
    fn covers(&self, version: &str) -> bool {
        self.versions
            .as_ref()
            .is_none_or(|lines| lines.iter().any(|line| line == version))
    }
}

/// The kind of an omitted command that names none.
const fn default_kind() -> CommandKind {
    CommandKind::Setting
}

impl Corrections {
    /// Whether `argument` is intentionally left without a generated type.
    pub(super) fn is_untyped(&self, argument: &UntypedArgument) -> bool {
        self.untyped.contains(argument)
    }

    /// The corrected synopsis text of `path` in the build of `version`, when an erratum of
    /// that line replaces the manual's.
    pub(super) fn synopsis(&self, path: &str, version: &str) -> Option<&str> {
        let erratum = self.errata.get(path)?;
        if erratum.arguments.is_none() && erratum.covers(version) {
            erratum.synopsis.as_deref()
        } else {
            None
        }
    }

    /// Adds every command the manuals omit, for all `models` of the version, and checks
    /// that each synopsis erratum still names a documented command.
    ///
    /// # Errors
    ///
    /// Returns a command error when an omitted command is documented after all, when an
    /// erratum names no documented command, or when an erratum synopsis does not parse.
    pub(super) fn complete(
        &self,
        union: &mut BTreeMap<String, Command>,
        version: &str,
        models: &BTreeSet<String>,
    ) -> Result<(), GateError> {
        for erratum in self
            .errata
            .values()
            .filter(|erratum| erratum.covers(version))
        {
            if let Some(types) = &erratum.types {
                retype(union, &erratum.path, types)?;
                continue;
            }
            let documented = union.contains_key(&erratum.path);
            let Some(arguments) = &erratum.arguments else {
                if documented {
                    continue;
                }
                return Err(command_error(
                    "catalog build",
                    format!(
                        "synopsis erratum {} names no documented command",
                        erratum.path
                    ),
                ));
            };
            if documented {
                return Err(command_error(
                    "catalog build",
                    format!("omitted command {} is documented now", erratum.path),
                ));
            }
            let synopsis = erratum
                .synopsis
                .as_deref()
                .and_then(parse_synopsis)
                .ok_or_else(|| {
                    command_error(
                        "catalog build",
                        format!("erratum synopsis of {} does not parse", erratum.path),
                    )
                })?;
            drop(union.insert(
                erratum.path.clone(),
                Command {
                    path: erratum.path.clone(),
                    models: models.clone(),
                    since: version.to_owned(),
                    page: 0,
                    source_url: String::new(),
                    provenance: Provenance {
                        source: erratum.source,
                        ..Provenance::default()
                    },
                    kind: erratum.kind,
                    prefix_no: erratum.kind == CommandKind::Setting,
                    multiple_input: false,
                    change_settings: erratum.kind == CommandKind::Setting,
                    persists_immediately: false,
                    group_entry: false,
                    interface_type: None,
                    context: None,
                    synopsis: Some(synopsis),
                    arguments: arguments.clone(),
                    parse_warnings: Vec::new(),
                },
            ));
        }
        Ok(())
    }
}

/// Replaces the generated type of each of `types` on the documented command `path`.
///
/// # Errors
///
/// Returns a command error when `path` is not documented or lacks a named argument, so an
/// erratum cannot outlive the manual row it corrects.
fn retype(
    union: &mut BTreeMap<String, Command>,
    path: &str,
    types: &BTreeMap<String, ValueType>,
) -> Result<(), GateError> {
    let command = union.get_mut(path).ok_or_else(|| {
        command_error(
            "catalog build",
            format!("type erratum {path} names no documented command"),
        )
    })?;
    for (name, kind) in types {
        let slot = command.arguments.get_mut(name).ok_or_else(|| {
            command_error(
                "catalog build",
                format!("type erratum {path} names no argument {name}"),
            )
        })?;
        slot.clone_from(kind);
    }
    Ok(())
}

/// Loads the untyped-argument allowlist and the synopsis errata.
///
/// # Errors
///
/// Returns an input or JSON parse error when a committed correction file is unavailable
/// or malformed.
pub(super) fn load(root: &Path) -> Result<Corrections, GateError> {
    Ok(Corrections {
        untyped: parse_json(root, "catalog/untyped-arguments.json")?,
        errata: parse_json::<Vec<Erratum>>(root, "catalog/synopsis-errata.json")?
            .into_iter()
            .map(|erratum| (erratum.path.clone(), erratum))
            .collect(),
    })
}

/// Reads one committed JSON correction file.
///
/// # Errors
///
/// Returns an input or JSON parse error.
fn parse_json<T>(root: &Path, relative: &str) -> Result<T, GateError>
where
    T: for<'de> Deserialize<'de>,
{
    let path = root.join(relative);
    serde_json::from_str(&read_text(&path)?).map_err(|source| {
        command_error(
            "catalog build",
            format!("cannot parse {}: {source}", path.display()),
        )
    })
}

/// Turns a bare optional word (`[ mac ]`) that names a typed row of the Arguments table
/// into that argument (`[ ‹mac› ]`). Keyword and Boolean rows stay literal words.
pub(super) fn promote_bare_arguments(
    grammar: Grammar,
    lines: &[&str],
) -> (Grammar, BTreeSet<String>) {
    let mut bare = BTreeSet::new();
    bare_optional_words(&grammar, &mut bare);
    let promoted = parse_arguments(lines, &bare)
        .into_iter()
        .filter(|(_, kind)| !matches!(kind, ValueType::Keyword(_) | ValueType::Boolean))
        .map(|(name, _)| name)
        .collect::<BTreeSet<_>>();
    (promote(grammar, &promoted), promoted)
}

/// Collects the words that are the whole content of an optional node.
fn bare_optional_words(grammar: &Grammar, out: &mut BTreeSet<String>) {
    match grammar {
        Grammar::Optional(inner) => match inner.as_ref() {
            Grammar::Keyword(word) => {
                let _inserted = out.insert(word.clone());
            }
            other @ (Grammar::Sequence(_)
            | Grammar::Optional(_)
            | Grammar::Group(_)
            | Grammar::Alternative(_)
            | Grammar::Argument(_)) => bare_optional_words(other, out),
        },
        Grammar::Sequence(nodes) | Grammar::Alternative(nodes) => {
            for node in nodes {
                bare_optional_words(node, out);
            }
        }
        Grammar::Group(inner) => bare_optional_words(inner, out),
        Grammar::Argument(_) | Grammar::Keyword(_) => {}
    }
}

/// Rewrites `[ word ]` as `[ ‹word› ]` for every promoted word.
fn promote(grammar: Grammar, promoted: &BTreeSet<String>) -> Grammar {
    match grammar {
        Grammar::Optional(inner) => Grammar::Optional(Box::new(match *inner {
            Grammar::Keyword(word) if promoted.contains(&word) => Grammar::Argument(word),
            other @ (Grammar::Keyword(_)
            | Grammar::Sequence(_)
            | Grammar::Optional(_)
            | Grammar::Group(_)
            | Grammar::Alternative(_)
            | Grammar::Argument(_)) => promote(other, promoted),
        })),
        Grammar::Sequence(nodes) => Grammar::Sequence(
            nodes
                .into_iter()
                .map(|node| promote(node, promoted))
                .collect(),
        ),
        Grammar::Alternative(nodes) => Grammar::Alternative(
            nodes
                .into_iter()
                .map(|node| promote(node, promoted))
                .collect(),
        ),
        Grammar::Group(inner) => Grammar::Group(Box::new(promote(*inner, promoted))),
        leaf @ (Grammar::Argument(_) | Grammar::Keyword(_)) => leaf,
    }
}

#[cfg(test)]
#[path = "corrections_tests.rs"]
mod tests;
