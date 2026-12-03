//! Inline trees and catalogs for the router merge tests: a tiny 5.1 catalog of manual
//! commands and a tree with one command of each shape.

use alloc::collections::BTreeMap;
use core::error::Error;
use std::{
    fs,
    path::{Path, PathBuf},
};

use serde_json::{Value, json};

use super::{Inputs, run};
use crate::{Verdict, catalog_build::Command};

/// One manual command as the generator writes it.
pub(super) fn manual(path: &str, synopsis: &Value, arguments: &Value) -> Value {
    json!({
        "path": path,
        "models": ["KN-1010", "KN-1811"],
        "since": "2.00",
        "page": 3_u16,
        "source_url": "https://example.invalid/cli.pdf",
        "kind": "Setting",
        "prefix_no": true,
        "multiple_input": false,
        "change_settings": true,
        "persists_immediately": false,
        "group_entry": false,
        "synopsis": synopsis,
        "arguments": arguments,
    })
}

/// A keyword node.
pub(super) fn word(text: &str) -> Value {
    json!({"node": "Keyword", "value": text})
}

/// An argument node.
pub(super) fn arg(text: &str) -> Value {
    json!({"node": "Argument", "value": text})
}

/// A repository root holding a tiny 5.1 catalog of manual commands.
pub(super) fn root() -> Result<tempfile::TempDir, Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let version = directory.path().join("catalog").join("5.1");
    fs::create_dir_all(&version)?;
    let interface = manual(
        "interface",
        &json!({"node": "Sequence", "value": [word("interface"), arg("name")]}),
        &json!({"name": {"type": "Interface"}}),
    );
    let mac = manual(
        "ip hotspot host",
        &json!({"node": "Sequence", "value": [word("ip"), word("hotspot"), word("host"), arg("mac")]}),
        &json!({"mac": {"type": "MacAddress"}}),
    );
    let lost = manual("crypto map", &word("crypto"), &json!({}));
    let kept = manual("ntp", &word("ntp"), &json!({}));
    let shards = [
        ("interface", vec![interface]),
        ("ip", vec![mac]),
        ("crypto", vec![lost]),
        ("ntp", vec![kept]),
    ];
    for (group, commands) in shards {
        let shard = json!({"version": "5.1", "group": group, "commands": commands});
        fs::write(
            version.join(format!("{group}.json")),
            serde_json::to_vec_pretty(&shard)?,
        )?;
    }
    let index = json!({
        "version": "5.1", "generator_version": 1_u8, "groups": [], "file_groups": [],
        "command_count": 4_u8, "reference_leaf_count": 100_u8, "synopsis_count": 99_u8,
        "synopsis_coverage_percent": 99_u8, "source_sha256s": {},
    });
    fs::write(
        version.join("index.json"),
        serde_json::to_vec_pretty(&index)?,
    )?;
    fs::create_dir_all(directory.path().join("crates/kcc-catalog/src"))?;
    fs::write(
        directory.path().join("catalog/overlay.toml"),
        "[[rci_layer]]\npaths = [\"whoami\"]\nreason = \"test\"\n\n[[action_show]]\npaths = [\"show dial\"]\nreason = \"test\"\n",
    )?;
    Ok(directory)
}

/// A node of a tree file; the description is router text that must never be stored.
pub(super) fn node(hint: &str, cr: bool, children: &[&str]) -> Value {
    let described = children
        .iter()
        .map(|child| ((*child).to_owned(), json!({"description": "router prose"})))
        .collect::<serde_json::Map<_, _>>();
    json!({"depth": 1_u8, "hint": hint, "cr": cr, "children": described, "choice_n": 0_u8})
}

/// A tree with one command of each shape.
pub(super) fn tree() -> Value {
    json!({"nodes": {
        "": node("", false, &["ipv6", "ip", "system", "nvox"]),
        "ipv6": node("", false, &["subnet"]),
        "ipv6 subnet": node("subnet {name}", false, &[]),
        "ipv6 subnet {name}": node("", false, &["mode", "debug"]),
        "ipv6 subnet {name} mode": node("mode (slaac | dhcp)", false, &["slaac", "dhcp"]),
        "ipv6 subnet {name} mode slaac": node("", true, &[]),
        "ipv6 subnet {name} debug": node("", true, &[]),
        "ip": node("", false, &["policy", "hotspot"]),
        "ip policy": node("", false, &["rate-limit"]),
        "ip policy rate-limit": node("rate-limit {interface}", false, &[]),
        "ip hotspot": node("", false, &["host"]),
        "interface {name}~Bridge": node("", false, &["beamforming", "secret-key"]),
        "interface {name}~Bridge beamforming": node("beamforming {mac} [{timeout}]", true, &[]),
        "interface {name}~Bridge secret-key": node("secret-key {shared-key} {public-key}", true, &[]),
        "nvox": node("", false, &["dect"]),
        "nvox dect": node("dect ...", false, &[]),
        "no": node("", false, &["ipv6"]),
        "no ipv6": node("", false, &[]),
        "whoami": node("", true, &[]),
    }})
}

/// Writes a tree file and returns its path.
pub(super) fn write_tree(directory: &Path, tree: &Value) -> Result<PathBuf, Box<dyn Error>> {
    let path = directory.join("tree.json");
    fs::write(&path, serde_json::to_vec(tree)?)?;
    Ok(path)
}

/// Runs the merge and returns the commands of the written catalog by path.
pub(super) fn merged(
    directory: &Path,
    tree: &Path,
    probes: Option<&Path>,
) -> Result<BTreeMap<String, Command>, Box<dyn Error>> {
    let mut sink = Vec::new();
    let verdict = run(
        directory,
        "5.1",
        &Inputs {
            tree,
            probes,
            model: Some("KN-1811"),
        },
        &mut sink,
    )?;
    assert_eq!(verdict, Verdict::Pass, "the merge passes");
    Ok(super::shards::load(directory, "5.1")?.commands)
}
