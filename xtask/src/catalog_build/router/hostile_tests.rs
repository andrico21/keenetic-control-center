//! Hostile trees: the merge turns neither the `no` subtree nor a node key that is not plain
//! words into a command.

use core::error::Error;

use serde_json::Value;

use super::fixtures::{merged, node, root, tree, write_tree};
use crate::catalog_build::provenance::Source;

/// The paths of the router-only commands the merge writes for `tree`.
fn router_only(tree: &Value) -> Result<Vec<String>, Box<dyn Error>> {
    let directory = root()?;
    let path = write_tree(directory.path(), tree)?;
    let commands = merged(directory.path(), &path, None)?;
    Ok(commands
        .values()
        .filter(|command| command.provenance.source == Source::Router)
        .map(|command| command.path.clone())
        .collect())
}

/// The fixture tree with `extra` nodes added.
fn with_nodes(extra: &[(&str, Value)]) -> Result<Value, Box<dyn Error>> {
    let mut document = tree();
    let nodes = document
        .pointer_mut("/nodes")
        .and_then(Value::as_object_mut)
        .ok_or("the fixture has nodes")?;
    for (key, value) in extra {
        drop(nodes.insert((*key).to_owned(), value.clone()));
    }
    Ok(document)
}

/// Todo 43: a node under `no` is a form of its command, never a command, whatever hint or
/// executable flag it carries.
#[test]
fn nodes_under_no_are_not_commands() -> Result<(), Box<dyn Error>> {
    let hostile = with_nodes(&[
        ("no ip zap-all", node("zap-all {name}", true, &[])),
        ("no zap-line", node("", true, &[])),
    ])?;
    let paths = router_only(&hostile)?;
    assert!(!paths.is_empty(), "the other router commands are still added");
    for path in &paths {
        assert!(!path.starts_with("no "), "{path}");
        assert!(!path.contains("zap"), "{path}");
    }
    Ok(())
}

/// Todo 43: a node key with a quote or a brace in a word (the crawler records one when a
/// hint holds literal quotes or braces) is junk and adds no command.
#[test]
fn a_node_key_that_is_not_plain_words_is_not_a_command() -> Result<(), Box<dyn Error>> {
    let hostile = with_nodes(&[
        ("ip zap\"quote", node("", true, &[])),
        ("ip zap}brace", node("", true, &[])),
        ("ip zap{open", node("", true, &[])),
        ("ip zap\"hint", node("zap\"hint {name}", true, &[])),
    ])?;
    let paths = router_only(&hostile)?;
    assert!(!paths.is_empty(), "the other router commands are still added");
    for path in &paths {
        assert!(!path.contains("zap"), "{path}");
        assert!(
            path.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, ' ' | '_' | '.' | '-')),
            "{path}"
        );
    }
    Ok(())
}
