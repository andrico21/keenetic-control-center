//! Which catalog paths are configuration, for a read of a configuration subtree.

#[cfg(test)]
use core::cell::Cell;

use crate::{Catalog, Command, CommandKind, CommandSource, Risk};

#[cfg(test)]
thread_local! {
    /// How many lists of next words this thread has built.
    static LISTS_BUILT: Cell<usize> = const { Cell::new(0) };
    /// How many commands this thread has classified by risk to decide whether they are
    /// configuration.
    static CLASSIFIED: Cell<usize> = const { Cell::new(0) };
}

/// How many lists of next words this thread has built so far.
#[cfg(test)]
pub(crate) fn lists_built() -> usize {
    LISTS_BUILT.with(Cell::get)
}

/// How many commands this thread has classified by risk so far: the costly step of
/// deciding whether a command is configuration.
#[cfg(test)]
pub(crate) fn classified() -> usize {
    CLASSIFIED.with(Cell::get)
}

/// Whether `command` keeps configuration.
///
/// A manual command is configuration when it is a setting; the catalog types `erase` and
/// `system reboot` as settings too, and their class says what they do. A command only the
/// router lists has no manual kind (its kind is a guess: a show, else an action), so the
/// manuals decide where it sits: it is configuration only beside manual settings, in a
/// namespace whose manual commands are settings. Nothing is executed either way: the
/// request is a `show rc` read of the tree. A destructive class is never configuration.
pub(crate) fn keeps_configuration(catalog: &Catalog, command: &Command) -> bool {
    let kept = match command.source {
        CommandSource::Manual | CommandSource::ReleaseNotes => command.kind == CommandKind::Setting,
        CommandSource::Router => {
            command.kind != CommandKind::Show
                && !command.path.starts_with("show ")
                && beside_manual_settings(catalog, command)
        }
    };
    #[cfg(test)]
    CLASSIFIED.with(|count| count.set(count.get().saturating_add(usize::from(kept))));
    kept && catalog.risk(&command.path) != Some(Risk::Destructive)
}

/// Whether the manuals type some direct neighbour of `command` as a setting and none as an
/// action: its parent has manual children below it that are settings only.
///
/// A name at the root of the command tree has no neighbours, and a parent the manuals do not
/// know has none either, so neither is configuration.
fn beside_manual_settings(catalog: &Catalog, command: &Command) -> bool {
    let Some((parent, _name)) = command.path.rsplit_once(' ') else {
        return false;
    };
    let neighbours = parent.split(' ').count().saturating_add(1);
    let mut setting = false;
    for neighbour in catalog.commands_below(parent).filter(|candidate| {
        candidate.source == CommandSource::Manual && candidate.path.split(' ').count() == neighbours
    }) {
        match neighbour.kind {
            CommandKind::Setting => setting = true,
            CommandKind::Action => return false,
            CommandKind::Show => {}
        }
    }
    setting
}

/// Whether the non-empty `path` is a configuration command of this view or a namespace that
/// holds one.
pub(super) fn is_configuration(catalog: &Catalog, path: &str) -> bool {
    catalog
        .commands_below(path)
        .any(|command| keeps_configuration(catalog, command))
}

/// The words a read of the subtree `path` (empty for the root of the tree) may name next.
///
/// The first words below the path are collected without classifying anything; a word is kept
/// when the range query of [`is_configuration`] finds a configuration command at or below it,
/// which stops at the first one. A list costs a lookup per distinct next word, not a risk
/// classification per command below the path.
pub(crate) fn next_words<'catalog>(catalog: &'catalog Catalog, path: &str) -> Vec<&'catalog str> {
    #[cfg(test)]
    LISTS_BUILT.with(|built| built.set(built.get().saturating_add(1)));
    let prefix = if path.is_empty() {
        String::new()
    } else {
        format!("{path} ")
    };
    let mut words = catalog
        .commands_below(path)
        .filter_map(|command| command.path.strip_prefix(&prefix))
        .filter_map(|rest| rest.split_whitespace().next())
        .collect::<Vec<_>>();
    words.sort_unstable();
    words.dedup();
    words.retain(|word| is_configuration(catalog, &format!("{prefix}{word}")));
    words
}
