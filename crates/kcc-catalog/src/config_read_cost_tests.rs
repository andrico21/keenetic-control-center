//! Todo 43a follow-up: a request that carries many items does not multiply the cost of the
//! list of words a read may name next, and the cheaper list is the same set of words.
#![expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::panic_in_result_fn,
    reason = "test assertions report a broken cost or equality contract"
)]

extern crate alloc;

use alloc::collections::BTreeSet;
use core::{error::Error, iter::once, time::Duration};
use std::time::Instant;

use kcc_rci::version::{FirmwareVersion, Stage};
use serde_json::json;

use crate::{
    Catalog, HttpMethod,
    validate::config_read::rule::{classified, keeps_configuration, lists_built, next_words},
};

/// The firmware lines the catalog covers.
pub(super) const LINES: [(u16, u16); 3] = [(4, 3), (5, 0), (5, 1)];

/// Items a batch carries, as many as the largest batch the MCP raw toolset takes.
const ITEMS: usize = 64;

/// The all-model view of a line, or one model's view of it.
pub(super) fn view(major: u16, minor: u16, model: Option<&str>) -> Result<Catalog, Box<dyn Error>> {
    Ok(Catalog::for_firmware_and_model(
        FirmwareVersion::new(major, minor, Stage::Release, 0, 0),
        model,
    )?)
}

/// Many items that name one unknown word at the root of the tree each build the list of
/// root words once, and a list costs a few risk classifications per root word, not one per
/// command of the tree.
///
/// A root word needs one classification: the range query stops at its first command that is
/// configuration. A word whose first commands are destructive needs more, so the bound is
/// twice the number of root words (the list takes about one per root word). Classifying every
/// command, as the list did before, is about fourteen times the number of root words.
#[test]
fn a_batch_of_unknown_root_words_does_not_multiply_the_cost_of_the_list()
-> Result<(), Box<dyn Error>> {
    for (major, minor) in LINES {
        let catalog = view(major, minor, None)?;
        let roots = catalog
            .commands()
            .filter_map(|command| command.path.split(' ').next())
            .collect::<BTreeSet<_>>()
            .len();
        let (lists, classifications) = (lists_built(), classified());
        let started = Instant::now();
        for _ in 0..ITEMS {
            let read = catalog.validate("", HttpMethod::Post, &json!({"show": {"rc": {"zz": {}}}}));
            assert!(read.is_err(), "{major}.{minor}");
        }
        assert_eq!(
            lists_built().saturating_sub(lists),
            ITEMS,
            "one list per item"
        );
        let spent = classified().saturating_sub(classifications);
        assert!(
            spent <= ITEMS * 2 * roots,
            "{major}.{minor}: {spent} classifications for {ITEMS} items and {roots} root words"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{major}.{minor}: a debug build validates {ITEMS} items in about a second"
        );
    }
    Ok(())
}

/// The words a read of the subtree `path` may name next, as the list was built before it
/// was made cheaper: every command at or below the path, classified.
fn walked_words<'catalog>(catalog: &'catalog Catalog, path: &str) -> Vec<&'catalog str> {
    let prefix = if path.is_empty() {
        String::new()
    } else {
        format!("{path} ")
    };
    let mut words = catalog
        .commands_below(path)
        .filter(|command| keeps_configuration(catalog, command))
        .filter_map(|command| command.path.strip_prefix(&prefix))
        .filter_map(|rest| rest.split_whitespace().next())
        .collect::<Vec<_>>();
    words.sort_unstable();
    words.dedup();
    words
}

/// Every prefix of every command path of the view, the root, and some paths that are none.
pub(super) fn paths(catalog: &Catalog) -> BTreeSet<String> {
    let mut paths = catalog
        .commands()
        .flat_map(|command| {
            let words = command.path.split(' ').collect::<Vec<_>>();
            (1..=words.len())
                .map(|count| {
                    words
                        .iter()
                        .take(count)
                        .copied()
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .collect::<Vec<_>>()
        })
        .collect::<BTreeSet<_>>();
    paths.extend(["", "zzz", "ip htt", "ip http ", "ip  http"].map(str::to_owned));
    paths
}

/// The list of next words is the set of words the walk of every command gave, at every path
/// of the all-model view and of every model view of every line.
#[test]
fn the_list_of_next_words_is_the_set_the_walk_of_every_command_gave() -> Result<(), Box<dyn Error>>
{
    let mut checked = 0_usize;
    for (major, minor) in LINES {
        let all = view(major, minor, None)?;
        let models = all
            .commands()
            .flat_map(|command| command.models.iter().map(String::as_str))
            .collect::<BTreeSet<_>>();
        for model in once(None).chain(models.into_iter().map(Some)) {
            let catalog = view(major, minor, model)?;
            for path in paths(&catalog) {
                assert_eq!(
                    next_words(&catalog, &path),
                    walked_words(&catalog, &path),
                    "{major}.{minor} {model:?} {path:?}"
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 100_000, "{checked}");
    Ok(())
}
