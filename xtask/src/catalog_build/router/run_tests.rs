//! Hermetic tests of the router merge as a run: probes, repeatability, rebuilds and refusals.

use alloc::collections::BTreeMap;
use core::error::Error;
use std::fs;

use serde_json::json;

use super::{
    Inputs, carry_over,
    fixtures::{merged, root, tree, write_tree},
    hint::{Problem, grammar},
    run,
};
use crate::catalog_build::{CommandKind, provenance::Source};

/// Todo 43: probes mark hidden and absent commands and add hidden reads without syntax.
#[test]
fn probes_mark_hidden_and_absent_commands_and_add_hidden_reads() -> Result<(), Box<dyn Error>> {
    let directory = root()?;
    let tree_path = write_tree(directory.path(), &tree())?;
    let probes = directory.path().join("probes.json");
    fs::write(
        &probes,
        serde_json::to_vec(&json!({
            "ntp": {"status": "hidden-present", "from": ["catalog"]},
            "crypto map": {"status": "absent", "variants_probed": 2_u8},
            "show lans": {"status": "hidden-present"},
            "ip route import": {"status": "hidden-present"},
            "show": {"status": "rci-only"},
            "interface": {"status": "in-tree"},
        }))?,
    )?;
    let commands = merged(directory.path(), &tree_path, Some(&probes))?;
    assert!(
        commands
            .get("ntp")
            .is_some_and(|command| command.provenance.hidden),
        "hidden manual command"
    );
    let lost = commands.get("crypto map").ok_or("manual command stays")?;
    assert!(
        lost.provenance.absent_on.contains("KN-1811"),
        "absent on the crawled model"
    );
    assert_eq!(
        lost.provenance.source,
        Source::Manual,
        "a manual command stays manual"
    );
    let shown = commands.get("show lans").ok_or("hidden read is added")?;
    assert!(
        shown.provenance.hidden && shown.synopsis.is_none(),
        "added without syntax"
    );
    assert!(
        !commands.contains_key("ip route import"),
        "a hidden configuration command with no syntax is left out"
    );
    Ok(())
}

/// A `show` path the overlay lists as acting is merged as an action, never a read; any other
/// router-listed `show` path stays a read.
#[test]
fn a_show_the_overlay_says_acts_is_merged_as_an_action() -> Result<(), Box<dyn Error>> {
    let directory = root()?;
    let tree_path = write_tree(directory.path(), &tree())?;
    let probes = directory.path().join("probes.json");
    fs::write(
        &probes,
        serde_json::to_vec(&json!({
            "show dial": {"status": "hidden-present"},
            "show lans": {"status": "hidden-present"},
        }))?,
    )?;
    let commands = merged(directory.path(), &tree_path, Some(&probes))?;
    let kind = |path: &str| commands.get(path).map(|command| command.kind);
    assert_eq!(kind("show dial"), Some(CommandKind::Action));
    assert_eq!(kind("show lans"), Some(CommandKind::Show));
    Ok(())
}

/// Todo 43: a second merge is byte-identical, and no router description is stored.
#[test]
fn merging_twice_changes_nothing_and_no_router_text_is_stored() -> Result<(), Box<dyn Error>> {
    let directory = root()?;
    let tree_path = write_tree(directory.path(), &tree())?;
    drop(merged(directory.path(), &tree_path, None)?);
    let snapshot = |name: &str| fs::read_to_string(directory.path().join("catalog/5.1").join(name));
    let first = (
        snapshot("ipv6.json")?,
        snapshot("index.json")?,
        snapshot("ntp.json")?,
    );
    drop(merged(directory.path(), &tree_path, None)?);
    let second = (
        snapshot("ipv6.json")?,
        snapshot("index.json")?,
        snapshot("ntp.json")?,
    );
    assert_eq!(first, second, "a second run is byte-identical");
    assert!(
        !first.0.contains("router prose"),
        "descriptions are dropped"
    );
    assert!(
        first.2.contains("\"source\": \"manual\""),
        "every manual command gains `source`"
    );
    assert!(
        first.1.contains("\"router\""),
        "the index records the observation"
    );
    Ok(())
}

/// Todo 43: a rebuild of the manual part carries the router part over.
#[test]
fn a_rebuild_of_the_manual_part_carries_the_router_part() -> Result<(), Box<dyn Error>> {
    let directory = root()?;
    let tree_path = write_tree(directory.path(), &tree())?;
    let committed = merged(directory.path(), &tree_path, None)?;
    let mut fresh = committed
        .iter()
        .filter(|(_, command)| command.provenance.source == Source::Manual)
        .map(|(path, command)| (path.clone(), command.clone()))
        .collect::<BTreeMap<_, _>>();
    let model = carry_over(directory.path(), "5.1", &mut fresh)?;
    assert_eq!(model.as_deref(), Some("KN-1811"));
    assert_eq!(
        fresh.len(),
        committed.len(),
        "router-only commands are carried over"
    );
    Ok(())
}

/// Todo 43: the merge needs a model and only the 5.1 line.
#[test]
fn a_model_is_required_and_only_5_1_is_observed() -> Result<(), Box<dyn Error>> {
    let directory = root()?;
    let tree_path = write_tree(directory.path(), &tree())?;
    let mut sink = Vec::new();
    let no_model = Inputs {
        tree: &tree_path,
        probes: None,
        model: None,
    };
    assert!(
        run(directory.path(), "5.1", &no_model, &mut sink).is_err(),
        "no model"
    );
    let named = Inputs {
        model: Some("KN-1811"),
        ..no_model
    };
    assert!(
        run(directory.path(), "5.0", &named, &mut sink).is_err(),
        "other line"
    );
    Ok(())
}

/// Todo 43: hints that are elided, unclean or malformed give no synopsis.
#[test]
#[expect(
    clippy::literal_string_with_formatting_args,
    reason = "the router writes its argument placeholders in braces"
)]
fn hints_that_are_not_plain_syntax_give_no_synopsis() {
    assert_eq!(grammar("rule ...").err(), Some(Problem::Elided));
    assert_eq!(
        grammar("power-cycle {pause in milliseconds}").err(),
        Some(Problem::UncleanName)
    );
    assert_eq!(
        grammar("auto-rescan [{hh:mm}] interval (1 | 6)").err(),
        Some(Problem::UncleanName)
    );
    assert_eq!(grammar("mode (slaac | dhcp").err(), Some(Problem::Unparsed));
    assert!(
        grammar("timeout {timeout-ms} [asymmetric {rate}]").is_ok(),
        "ordinary syntax parses"
    );
}
