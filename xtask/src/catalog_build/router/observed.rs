//! Exact-path `help` probes of commands the tree crawl did not list: present but unlisted,
//! or absent on the probed router.

use alloc::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use super::{
    super::{Command, provenance::Source},
    draft::Draft,
};

/// One probe result; the other members of a probe record are not read.
#[derive(Debug, Deserialize)]
struct Entry {
    /// `hidden-present`, `absent`, `in-tree` or `rci-only`.
    status: String,
}

/// What the probes found, by keyword path.
#[derive(Debug, Default)]
pub(super) struct Observed {
    /// Paths the router answers although its `help` does not list them.
    pub hidden: BTreeSet<String>,
    /// Paths the router does not know.
    pub absent: BTreeSet<String>,
}

/// What applying probes did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Applied {
    /// Hidden `show` commands the catalog did not have, added without syntax.
    pub added: usize,
    /// Hidden configuration commands the catalog does not have and no syntax is known for.
    pub left_out: BTreeSet<String>,
}

impl Observed {
    /// Reads a probe file: an object from keyword path to a record with a `status`.
    ///
    /// # Errors
    ///
    /// Returns the JSON error when the text is not such an object.
    pub(super) fn parse(text: &str) -> Result<Self, serde_json::Error> {
        let entries: BTreeMap<String, Entry> = serde_json::from_str(text)?;
        let mut found = Self::default();
        for (path, entry) in entries {
            let _inserted = match entry.status.as_str() {
                "hidden-present" => found.hidden.insert(path),
                "absent" => found.absent.insert(path),
                _ => false,
            };
        }
        Ok(found)
    }

    /// Marks hidden commands and the manual commands the router lacks. A hidden `show`
    /// path no catalog line has is added without syntax; any other unknown hidden path is
    /// reported, never invented.
    pub(super) fn apply(
        &self,
        commands: &mut BTreeMap<String, Command>,
        model: &str,
        version: &str,
    ) -> Applied {
        let mut applied = Applied::default();
        for path in &self.hidden {
            if let Some(command) = commands.get_mut(path) {
                command.provenance.hidden = true;
            } else if path.starts_with("show ") {
                drop(commands.insert(
                    path.clone(),
                    Draft::unread(path).into_command(model, version),
                ));
                applied.added = applied.added.saturating_add(1);
            } else {
                let _inserted = applied.left_out.insert(path.clone());
            }
        }
        for path in &self.absent {
            if let Some(command) = commands.get_mut(path)
                && command.provenance.source == Source::Manual
            {
                let _inserted = command.provenance.absent_on.insert(model.to_owned());
            }
        }
        applied
    }
}
