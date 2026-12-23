//! Hermetic tests of the router merge as a run: probes, repeatability, rebuilds and refusals.

use alloc::collections::BTreeMap;
use core::error::Error;
use std::fs;

use serde_json::{Value, json};

use super::{
    Inputs, carry_over, descriptions,
    fixtures::{manual, merged, root, tree, word, write_tree},
    hint::{Problem, grammar},
    run, shards,
};
use crate::{
    Verdict,
    catalog_build::{CommandKind, provenance::Source},
};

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

/// Todo 43: the merge needs a model and a line a router has been crawled for.
#[test]
fn a_model_is_required_and_only_the_observed_lines_are_merged() -> Result<(), Box<dyn Error>> {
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

/// The 5.2 merge keeps the commands the release notes name, and a tree node that spells one is
/// not a second, router-only command.
#[test]
fn a_release_notes_command_survives_the_merge_of_the_5_2_line() -> Result<(), Box<dyn Error>> {
    let directory = root()?;
    let catalog = directory.path().join("catalog");
    fs::rename(catalog.join("5.1"), catalog.join("5.2"))?;
    let shard = catalog.join("5.2").join("ip.json");
    let mut document = serde_json::from_slice::<Value>(&fs::read(&shard)?)?;
    let mut noted = manual("ip policy rate-limit", &word("ip"), &json!({}));
    drop(
        noted
            .as_object_mut()
            .ok_or("a command is an object")?
            .insert("source".to_owned(), json!("release-notes")),
    );
    document
        .get_mut("commands")
        .and_then(Value::as_array_mut)
        .ok_or("the shard has a commands array")?
        .push(noted);
    fs::write(&shard, serde_json::to_vec_pretty(&document)?)?;
    let tree_path = write_tree(directory.path(), &tree())?;
    let mut sink = Vec::new();
    let verdict = run(
        directory.path(),
        "5.2",
        &Inputs {
            tree: &tree_path,
            probes: None,
            model: Some("KN-1811"),
        },
        &mut sink,
    )?;
    assert_eq!(verdict, Verdict::Pass, "the 5.2 merge passes");
    let commands = shards::load(directory.path(), "5.2")?.commands;
    assert_eq!(
        commands
            .get("ip policy rate-limit")
            .map(|command| command.provenance.source),
        Some(Source::ReleaseNotes),
        "a release-notes command is kept, not recomputed as a router one"
    );
    assert!(
        commands
            .values()
            .any(|command| command.provenance.source == Source::Router),
        "the router part is added"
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

/// Todo 43 A1b: the descriptions are stored apart from the shards.
///
/// The file holds the router's text for catalog keyword paths
/// only, capped at the 12-word limit, under the header naming whose text it is; it is
/// embedded apart from the shards and the next merge leaves it alone.
#[test]
fn descriptions_are_stored_apart_capped_and_only_for_catalog_paths() -> Result<(), Box<dyn Error>> {
    let directory = root()?;
    let tree_path = write_tree(directory.path(), &tree())?;
    drop(merged(directory.path(), &tree_path, None)?);
    let long = "one two three four five six seven eight nine ten eleven twelve thirteen";
    let described = write_tree(
        directory.path(),
        &json!({"nodes": {
            "": {"children": {"ip": "configure IP parameters", "ntp": long, "secretname": "x"}},
            "ip": {"children": {"hotspot": {"description": "configure hotspot"}, "arp": ""}},
            "interface {name}~Bridge": {"children": {"beamforming": "configure beamforming"}},
            "no": {"children": {"ip": "negated"}},
        }}),
    )?;
    let mut sink = Vec::new();
    let verdict = descriptions::run(directory.path(), "5.1", &described, &mut sink)?;
    assert_eq!(verdict, Verdict::Pass, "the descriptions are written");
    let file = directory.path().join("catalog/5.1/descriptions.json");
    let written = serde_json::from_str::<Value>(&fs::read_to_string(&file)?)?;
    assert_eq!(
        written,
        json!({
            "notice": descriptions::NOTICE,
            "descriptions": {
                "interface beamforming": "configure beamforming",
                "ip": "configure IP parameters",
                "ip hotspot": "configure hotspot",
                "ntp": "one two three four five six seven eight nine ten eleven twelve",
            },
        })
    );
    let generated =
        fs::read_to_string(directory.path().join("crates/kcc-catalog/src/generated.rs"))?;
    let (files, texts) = generated
        .split_once("DESCRIPTIONS")
        .ok_or("the descriptions have their own table")?;
    assert!(!files.contains("descriptions.json"), "not a shard");
    assert!(texts.contains("catalog/5.1/descriptions.json"), "embedded");
    let before = fs::read_to_string(&file)?;
    drop(merged(directory.path(), &tree_path, None)?);
    assert_eq!(
        fs::read_to_string(&file)?,
        before,
        "the merge keeps the file"
    );
    Ok(())
}
