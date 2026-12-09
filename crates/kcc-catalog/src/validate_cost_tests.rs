//! Todo 43a follow-up: what a valid body costs the ordinary validator does not scale with the
//! size of the catalog, and the list of children is the same set the walk of every command gave.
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

use serde_json::{Map, Value, json};

use crate::{
    Argument, ArgumentKind, Catalog, HttpMethod,
    config_read_bounds_tests::unknown_keys,
    config_read_cost_tests::{LINES, paths, view},
    runtime::full_walks,
    validate::{child_names, siblings_built},
};

/// The words below `path` as the validator found them before the range query: a walk of every
/// command of the view (here its paths, listed once), the reference the range query must equal.
fn walked_children(commands: &[&str], path: &str) -> BTreeSet<String> {
    let prefix = if path.is_empty() {
        String::new()
    } else {
        format!("{path} ")
    };
    commands
        .iter()
        .filter_map(|command| command.strip_prefix(&prefix))
        .filter_map(|suffix| suffix.split_whitespace().next())
        .map(str::to_owned)
        .collect()
}

/// Endings that turn a path into one that is no command prefix.
const SUFFIXES: [&str; 4] = [" ", " zz", "!", "\t"];

/// The children of a path are the set the walk of every command gave, at every path of the
/// all-model view and of every model view of every line, and at paths that are no prefix of a
/// command.
#[test]
fn the_children_of_a_path_are_the_set_the_walk_of_every_command_gave() -> Result<(), Box<dyn Error>>
{
    let (mut checked, mut listed) = (0_usize, 0_usize);
    for (major, minor) in LINES {
        let all = view(major, minor, None)?;
        let models = all
            .commands()
            .flat_map(|command| command.models.iter().map(String::as_str))
            .collect::<BTreeSet<_>>();
        for model in once(None).chain(models.into_iter().map(Some)) {
            let catalog = view(major, minor, model)?;
            let commands = catalog
                .commands()
                .map(|command| command.path.as_str())
                .collect::<Vec<_>>();
            let prefixes = paths(&catalog);
            let ends = if model.is_none() { &SUFFIXES[..] } else { &[] };
            for path in prefixes.iter().cloned().chain(
                prefixes
                    .iter()
                    .flat_map(|path| ends.iter().map(move |end| format!("{path}{end}"))),
            ) {
                let children = child_names(&catalog, &path);
                assert_eq!(
                    children,
                    walked_children(&commands, &path),
                    "{major}.{minor} {model:?} {path:?}"
                );
                checked += 1;
                listed += usize::from(!children.is_empty());
            }
        }
    }
    assert!(checked > 100_000, "{checked}");
    assert!(listed > 10_000, "{listed}");
    Ok(())
}

/// A value the argument accepts.
fn value_of(argument: &Argument) -> Value {
    match argument.kind {
        ArgumentKind::Integer => json!(argument.minimum.or(argument.maximum).unwrap_or(1)),
        ArgumentKind::IpAddress => json!("192.0.2.1"),
        ArgumentKind::IpMask => json!("255.255.255.0"),
        ArgumentKind::IpAddressMask => json!("192.0.2.0/24"),
        ArgumentKind::MacAddress => json!("02:00:00:00:00:01"),
        ArgumentKind::ObjectName | ArgumentKind::String => json!("host-1"),
        ArgumentKind::Keyword if argument.name == "transfer-code" => json!("a"),
        ArgumentKind::Keyword => json!(
            argument
                .values
                .iter()
                .find(|word| *word != "number")
                .map_or("a", String::as_str)
        ),
        ArgumentKind::Password => {
            json!("x".repeat(usize::try_from(argument.minimum.unwrap_or(8).max(1)).unwrap_or(8)))
        }
    }
}

/// A valid body that names every command of the view once, with a value for each argument.
fn whole_body(catalog: &Catalog) -> Result<Value, Box<dyn Error>> {
    let mut root = Value::Object(Map::new());
    for command in catalog.commands() {
        let mut node = &mut root;
        for word in command.path.split(' ') {
            let entry = node
                .as_object_mut()
                .ok_or("a node is an object")?
                .entry(word.to_owned())
                .or_insert_with(|| json!({}));
            if !entry.is_object() {
                *entry = json!({});
            }
            node = entry;
        }
        let object = node.as_object_mut().ok_or("a node is an object")?;
        for (name, argument) in &command.arguments {
            let _old = object.insert(name.clone(), value_of(argument));
        }
    }
    Ok(root)
}

/// A valid body that names every command of a line walks the whole catalog a bounded number of
/// times and lists no siblings.
///
/// The bound is two walks per word at the root of the tree: the root list of the validator and
/// the one of the classification are two, and a design may need one per root word, but the
/// body holds about a thousand nodes, and a walk per node (twice or three times each, as the
/// validator did) is thousands of walks. The bound grows with the root words, not with the
/// nodes of the body.
#[test]
fn a_valid_body_naming_every_command_walks_the_whole_catalog_a_bounded_number_of_times()
-> Result<(), Box<dyn Error>> {
    for (major, minor) in LINES {
        let catalog = view(major, minor, None)?;
        let roots = child_names(&catalog, "").len();
        let body = whole_body(&catalog)?;
        let (walks, lists) = (full_walks(), siblings_built());
        let read = catalog.validate("", HttpMethod::Post, &body);
        assert!(read.is_ok(), "{major}.{minor}: {:?}", read.err());
        let spent = full_walks().saturating_sub(walks);
        assert!(
            spent <= roots * 2,
            "{major}.{minor}: {spent} walks of the catalog for {roots} root words"
        );
        assert_eq!(siblings_built(), lists, "{major}.{minor}: a valid body");
    }
    Ok(())
}

/// A node lists its siblings once, for its first unknown member, and a node with no unknown
/// member lists none.
#[test]
fn a_node_lists_its_siblings_once_and_only_for_an_unknown_member() -> Result<(), Box<dyn Error>> {
    let catalog = view(5, 1, None)?;
    let lists = |path: &str, body: &Value| -> (usize, usize) {
        let before = siblings_built();
        let issues = catalog
            .validate(path, HttpMethod::Post, body)
            .err()
            .unwrap_or_default();
        (siblings_built().saturating_sub(before), issues.len())
    };
    assert_eq!(lists("ip hotspot host", &unknown_keys(3)), (1, 3));
    assert_eq!(lists("ip hotspot host", &json!({})), (0, 0));
    let two_nodes =
        json!({"ip": {"hotspot": {"host": unknown_keys(3)}}, "system": unknown_keys(3)});
    assert_eq!(lists("", &two_nodes), (2, 6));
    Ok(())
}

/// The whole-catalog body of the newest line validates in a few seconds: a coarse guard against
/// a return of the cost per node (about a minute for a few such bodies before), not a
/// measurement.
#[test]
fn the_whole_catalog_body_of_the_newest_line_validates_in_a_few_seconds()
-> Result<(), Box<dyn Error>> {
    let catalog = view(5, 1, None)?;
    let body = whole_body(&catalog)?;
    let started = Instant::now();
    let read = catalog.validate("", HttpMethod::Post, &body);
    assert!(read.is_ok(), "{:?}", read.err());
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "a debug build validates the body in well under a second"
    );
    Ok(())
}
