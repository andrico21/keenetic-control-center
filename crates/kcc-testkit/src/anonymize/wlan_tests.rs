//! The ids of the mesh Wi-Fi networks (`mws wlan <id>`) are names the anonymizer aliases.
//!
//! They are aliased as the keys of the `mws wlan` map, as the root of `show mws wlan` and as the
//! word after `wlan` in a configuration line, all to the same alias.
//!
//! Every planted id is built at run time. Assertion messages never carry a planted value.

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::Anonymizer;

/// An anonymizer with a fixed key, so failures reproduce.
fn fixed() -> Anonymizer {
    Anonymizer::from_key(Zeroizing::new([7_u8; 64]))
}

/// The ids of two networks, the first of at least four characters.
fn ids() -> (String, String) {
    (
        format!("{}-{}", "amber", 41_u8),
        format!("{}-{}", "cedar", 42_u8),
    )
}

/// The networks `first` and `second` as `show rc mws` and `show mws wlan` list them.
fn networks(first: &str, second: &str) -> Value {
    json!({first: {"enable": true}, second: {"enable": true, "band": ["0"]}})
}

/// The keys of `value`, in order.
fn keys(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_object)
        .map_or_default(|object| object.keys().cloned().collect())
}

/// The alias the configuration tree gives the network `id`.
fn alias_in_tree(anonymizer: &mut Anonymizer, id: &str) -> Option<String> {
    let written = anonymizer.json(&json!({"mws": {"wlan": {id: {}}}})).ok()?;
    keys(written.pointer("/mws/wlan")).pop()
}

/// The keys of the `mws wlan` map are names: each id is one alias, two ids are two aliases,
/// and the ids are learned.
///
/// # Panics
///
/// Panics when a key stays, two ids share an alias or an id is not learned.
#[test]
fn the_keys_of_the_mws_wlan_map_are_aliased() {
    let (first, second) = ids();
    let mut anonymizer = fixed();
    let written = anonymizer
        .json(&json!({"mws": {"wlan": networks(&first, &second)}}))
        .ok();
    let aliases = keys(written.as_ref().and_then(|tree| tree.pointer("/mws/wlan")));
    assert_eq!(aliases.len(), 2, "two ids, two aliases");
    assert!(
        aliases.iter().all(|alias| alias.starts_with("host-")),
        "name aliases"
    );
    assert_eq!(
        written.and_then(|tree| tree
            .pointer("/mws/wlan")
            .map(|map| map.to_string().contains("amber"))),
        Some(false),
        "an id was written"
    );
    for id in [&first, &second] {
        assert!(
            anonymizer
                .identifiers()
                .iter()
                .any(|found| &found.value == id),
            "an id is not learned"
        );
    }
}

/// The root of `show mws wlan` is the same map: read first, before any id is learned, its keys
/// are aliases, and the configuration tree then gives the same ids the same aliases.
///
/// # Panics
///
/// Panics when a key stays, an alias differs or a member changes.
#[test]
fn the_root_of_show_mws_wlan_gets_the_same_aliases() {
    let (first, second) = ids();
    let mut anonymizer = fixed();
    let root = anonymizer.wlans(&networks(&first, &second)).ok();
    let tree = anonymizer
        .json(&json!({"mws": {"wlan": networks(&first, &second)}}))
        .ok();
    let aliases = keys(root.as_ref());
    assert_eq!(aliases.len(), 2, "two ids, two aliases");
    assert!(
        aliases.iter().all(|alias| alias.starts_with("host-")),
        "a key stayed"
    );
    assert_eq!(
        keys(
            tree.as_ref()
                .and_then(|written| written.pointer("/mws/wlan"))
        ),
        aliases,
        "one alias per id"
    );
    assert_eq!(
        root.as_ref()
            .and_then(|answer| answer.pointer("/host-1/enable")),
        Some(&json!(true)),
        "a network keeps its members"
    );
}

/// The word after `wlan` in a configuration line is the alias the id has in the tree.
///
/// That holds in the nested form, after `mws` and after a member's `wlan`. Ids of fewer than
/// four characters are not learned, so only this rule aliases them; a `wlan` outside the mesh
/// names no id.
///
/// # Panics
///
/// Panics when an id stays, differs from its alias in the tree, or another word changes.
#[test]
fn the_word_after_wlan_in_a_configuration_line_is_the_alias() {
    let (nested, flat, member) = ("ab7", "cd8", "ef9");
    let mut anonymizer = fixed();
    let (nested_alias, flat_alias, member_alias) = (
        alias_in_tree(&mut anonymizer, nested).unwrap_or_default(),
        alias_in_tree(&mut anonymizer, flat).unwrap_or_default(),
        alias_in_tree(&mut anonymizer, member).unwrap_or_default(),
    );
    let config = format!(
        "! $$$ Model: KN-1811\nmws\n wlan {nested}\n member m1 wlan {member} disable-band all\n!\nmws wlan {flat} enable\nplain wlan {nested}\n"
    );
    let written = anonymizer.config(&config).unwrap_or_default();
    for line in [
        format!("wlan {nested_alias}"),
        format!("member m1 wlan {member_alias} disable-band all"),
        format!("mws wlan {flat_alias} enable"),
        format!("plain wlan {nested}"),
    ] {
        assert!(
            written.lines().any(|found| found.trim() == line),
            "a line keeps an id, lost its alias or lost a word"
        );
    }
}
