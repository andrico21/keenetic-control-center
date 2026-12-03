//! A router-only command before it becomes a catalog record.

use alloc::collections::{BTreeMap, BTreeSet};

use super::super::{
    Command, CommandKind, Grammar, ValueType,
    provenance::{Provenance, Source},
};

/// Facts the router's tree gave about one command no manual documents.
#[derive(Debug)]
pub(super) struct Draft {
    /// Full command path.
    pub path: String,
    /// The router lists the bare keyword path as an executable line.
    pub executable: bool,
    /// The router answers the command but its `help` does not list it.
    pub hidden: bool,
    /// Spelled synopsis, when the hint could be read.
    pub synopsis: Option<Grammar>,
    /// Argument types named by the hint.
    pub arguments: BTreeMap<String, ValueType>,
    /// Why there is no synopsis.
    pub warnings: Vec<String>,
}

impl Draft {
    /// A command the router answers but whose syntax nobody read: no synopsis, no
    /// arguments, a warning that says so.
    pub(super) fn unread(path: &str) -> Self {
        Self {
            path: path.to_owned(),
            executable: false,
            hidden: true,
            synopsis: None,
            arguments: BTreeMap::new(),
            warnings: vec!["router syntax was not read".to_owned()],
        }
    }

    /// The catalog record: seen on `model` only, never a `no` form claimed, and a `show`
    /// path is a read while every other command is an action.
    pub(super) fn into_command(self, model: &str, version: &str) -> Command {
        let kind = if self.path == "show" || self.path.starts_with("show ") {
            CommandKind::Show
        } else {
            CommandKind::Action
        };
        Command {
            path: self.path,
            models: BTreeSet::from([model.to_owned()]),
            since: version.to_owned(),
            page: 0,
            source_url: String::new(),
            provenance: Provenance {
                source: Source::Router,
                hidden: self.hidden,
                absent_on: BTreeSet::new(),
                executable: self.executable,
                prefix_no_unknown: true,
            },
            kind,
            prefix_no: false,
            multiple_input: false,
            change_settings: false,
            persists_immediately: false,
            group_entry: false,
            interface_type: None,
            context: None,
            synopsis: self.synopsis,
            arguments: self.arguments,
            parse_warnings: self.warnings,
        }
    }
}
