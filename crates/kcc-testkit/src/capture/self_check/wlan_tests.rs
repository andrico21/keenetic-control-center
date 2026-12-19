//! The identifiers of the mesh Wi-Fi networks (`mws wlan <id>`): names the owner chose.
//!
//! The keys of the `mws wlan` map (in the whole configuration tree, in `show rc mws` and as the
//! root of `show mws wlan`) are aliased like every other name-keyed map, and the same id is the
//! same alias in the answers that hold it as a value and in the configuration lines. Every
//! planted id is built at run time or taken from the offline command catalog; no message
//! carries one.
#![expect(
    clippy::missing_errors_doc,
    clippy::panic_in_result_fn,
    reason = "test code fails by panicking and is not rendered API documentation"
)]

use core::{error::Error, str::FromStr as _};

use kcc_catalog::Catalog;
use kcc_rci::version::FirmwareVersion;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{
    collision_tests::{Checked, checked},
    pipeline_tests::answered,
    structural_tests::data_word,
};
use crate::capture::{Captured, Item, Raw, RawBody, Rendered, Request, paths::PathList};

/// Test result.
type TestResult = Result<(), Box<dyn Error>>;

/// The items of a paths file as the capture reads them on a KN-1811 with 5.2.2.
pub(super) fn listed(paths: &str) -> Result<Vec<Item>, Box<dyn Error>> {
    let catalog =
        Catalog::for_firmware_and_model(FirmwareVersion::from_str("5.2.2")?, Some("KN-1811"))?;
    Ok(PathList::parse(paths)?.admit(&catalog)?)
}

/// One network as `show rc mws` keeps it.
pub(super) fn network() -> Value {
    json!({"band": ["0", "1"], "enable": true, "ssid": {"name": "planted"}})
}

/// The running configuration that sets the networks `first` and `second`, in the nested and in
/// the flat form, and a member's own line for `second`.
fn configuration(first: &str, second: &str) -> Raw {
    Raw::Config(Zeroizing::new(format!(
        "! $$$ Model: KN-1811\nmws\n wlan {first}\n member member-{} wlan {second} disable-band all\n!\nmws wlan {second} enable\n",
        1_u8
    )))
}

/// The capture of a router whose interface description is `first`, whose mesh has the two
/// networks `first` and `second`, and that holds `first` as a value of a member answer.
fn mesh(first: &str, second: &str) -> Result<Vec<Captured>, Box<dyn Error>> {
    let both = json!({first: network(), second: network()});
    let mut captured = vec![
        answered(
            "show-interface",
            Request::Show("show/interface"),
            json!({"Bridge0": {"description": first}}),
        ),
        answered("rci-root", Request::Root, json!({"mws": {"wlan": &both}})),
        (
            Item::new("running-config", Request::RunningConfig),
            Ok(RawBody(configuration(first, second))),
        ),
        answered(
            "show-mws-member",
            Request::Show("show/mws/member"),
            json!([{"member": "member-1", "wlan": [first]}]),
        ),
    ];
    for (item, answer) in listed("show rc mws\nshow mws wlan")?
        .into_iter()
        .zip([json!({"mws": {"wlan": &both}}), both])
    {
        captured.push(answered(&item.name, item.request, answer));
    }
    Ok(captured)
}

/// The parsed file `name` of `rendered`.
pub(super) fn file(rendered: &Rendered, name: &str) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::from_str(
        rendered.files.get(name).ok_or("a file was not written")?,
    )?)
}

/// The keys of the object of `value` at `pointer`, in order.
pub(super) fn keys_at(value: &Value, pointer: &str) -> Vec<String> {
    value
        .pointer(pointer)
        .and_then(Value::as_object)
        .map_or_default(|object| object.keys().cloned().collect())
}

/// A second four-letter id, unlike the first.
pub(super) fn other_word() -> String {
    ['m', 'k', 'v', 'w'].into_iter().collect()
}

/// The capture passed both checks and its directory was kept.
///
/// # Panics
///
/// Panics when the directory was deleted.
pub(super) fn delivered(outcome: Checked) -> Result<Rendered, Box<dyn Error>> {
    let (result, kept) = outcome;
    assert!(kept, "the directory was deleted");
    Ok(result?)
}

/// The owner's capture: an id that is also an interface description is aliased as a key of
/// every `mws wlan` map and read the same everywhere else.
///
/// The keys keep their place and count, two ids are two aliases, the alias is the one the
/// description has, the member answer and the configuration lines hold it too, and no id is
/// written anywhere.
///
/// # Panics
///
/// Panics when the capture is refused, an alias differs or an id is written.
#[test]
fn a_wlan_id_is_one_alias_in_every_file_that_holds_it() -> TestResult {
    let (first, second) = (data_word()?, other_word());
    let rendered = delivered(checked(&mesh(&first, &second)?)?)?;
    let tree = keys_at(&file(&rendered, "rci-root.json")?, "/mws/wlan");
    assert_eq!(tree.len(), 2, "two ids, two aliases");
    assert_ne!(tree.first(), tree.get(1), "the aliases differ");
    assert!(
        tree.iter().all(|alias| alias.starts_with("host-")),
        "name aliases"
    );
    assert_eq!(
        keys_at(&file(&rendered, "show-rc-mws.json")?, "/mws/wlan"),
        tree,
        "show rc mws"
    );
    assert_eq!(
        keys_at(&file(&rendered, "show-mws-wlan.json")?, ""),
        tree,
        "show mws wlan"
    );
    let member = file(&rendered, "show-mws-member.json")?;
    let interface = file(&rendered, "show-interface.json")?;
    let described = interface
        .pointer("/Bridge0/description")
        .and_then(Value::as_str)
        .ok_or("no description")?;
    assert!(
        tree.iter().any(|alias| alias == described),
        "the description and the id are one alias"
    );
    assert_eq!(
        member.pointer("/0/wlan/0").and_then(Value::as_str),
        Some(described),
        "the member answer holds the id's alias"
    );
    let configuration = rendered
        .files
        .get("running-config.txt")
        .ok_or("no configuration")?;
    for alias in &tree {
        assert!(
            configuration.contains(&format!("wlan {alias}")),
            "a configuration line lacks an alias"
        );
    }
    let written: String = rendered.files.values().cloned().collect();
    for id in [&first, &second] {
        assert!(!written.to_lowercase().contains(id), "an id was written");
    }
    Ok(())
}

/// The ids of two networks: four letters or more, which the anonymizer learns, or three
/// characters, which it does not.
fn pair(short: bool) -> Result<(String, String), Box<dyn Error>> {
    Ok(if short {
        ("ab7".to_owned(), "cd8".to_owned())
    } else {
        (data_word()?, other_word())
    })
}

/// A capture and the two files of it that hold the keys of the networks.
type Alone = (Vec<Captured>, [&'static str; 2]);

/// The capture of a configuration tree alone, or of the listing alone.
///
/// It holds the networks `both` and an interface described as `description`.
fn alone(tree: bool, both: &Value, description: &str) -> Result<Alone, Box<dyn Error>> {
    let mut captured = vec![answered(
        "show-interface",
        Request::Show("show/interface"),
        json!({"Bridge0": {"description": description}}),
    )];
    if !tree {
        captured.extend(listing(both)?);
        return Ok((captured, ["show-mws-wlan.json", "show-mws-wlan.json"]));
    }
    let wrapped = json!({"mws": {"wlan": both}});
    captured.push(answered("rci-root", Request::Root, wrapped.clone()));
    for item in listed("show rc mws")? {
        captured.push(answered(&item.name, item.request, wrapped.clone()));
    }
    Ok((captured, ["rci-root.json", "show-rc-mws.json"]))
}

/// The configuration tree alone, or the listing alone, is enough to alias the ids.
///
/// Each is a name-keyed map of its own, whether the ids are learned (and then the interface
/// description that is spelled like the first id is the same alias) or too short to be.
///
/// # Panics
///
/// Panics when a capture is refused, a key stays or two ids share an alias.
#[test]
fn the_tree_alone_or_the_listing_alone_aliases_the_ids() -> TestResult {
    for (tree, short) in [(true, false), (true, true), (false, false), (false, true)] {
        let (first, second) = pair(short)?;
        let both = json!({first.clone(): network(), second.clone(): network()});
        let (captured, files) = alone(tree, &both, &first)?;
        let rendered = delivered(checked(&captured)?)?;
        let at = if tree { "/mws/wlan" } else { "" };
        for name in files {
            let aliases = keys_at(&file(&rendered, name)?, at);
            assert!(
                aliases.len() == 2 && aliases.iter().all(|alias| alias.starts_with("host-")),
                "tree {tree}, short {short}: two ids, two aliases"
            );
        }
        let written: String = rendered.files.values().cloned().collect();
        assert!(
            !written.contains(&first) && !written.contains(&second),
            "tree {tree}, short {short}: an id was written"
        );
    }
    Ok(())
}

/// A `wlan` map inside the rows of `mws member` holds ids too.
///
/// That is the 5.2 `mws member <member> wlan <id> disable-band <band>`: the alias of the id is
/// learned from the network map, and the same capture is delivered.
///
/// # Panics
///
/// Panics when the capture is refused or the row's key is not the alias of the id.
#[test]
fn a_wlan_map_in_a_member_row_takes_the_alias_of_its_id() -> TestResult {
    let (first, second) = (data_word()?, other_word());
    let row = json!({"member": "member-1", "wlan": {first.clone(): {"disable-band": ["0"]}}});
    let captured = vec![
        answered(
            "show-interface",
            Request::Show("show/interface"),
            json!({"Bridge0": {"description": first}}),
        ),
        answered(
            "rci-root",
            Request::Root,
            json!({"mws": {
                "wlan": {first: network(), second: network()},
                "member": [row],
            }}),
        ),
    ];
    let rendered = delivered(checked(&captured)?)?;
    let tree = file(&rendered, "rci-root.json")?;
    let described = file(&rendered, "show-interface.json")?
        .pointer("/Bridge0/description")
        .cloned();
    assert_eq!(
        keys_at(&tree, "/mws/member/0/wlan")
            .first()
            .map(String::as_str),
        described.as_ref().and_then(Value::as_str),
        "the row holds the id's alias"
    );
    Ok(())
}

/// The members of a network stay as they are: only the key text changes.
///
/// # Panics
///
/// Panics when a network loses or gains a member.
#[test]
fn a_network_keeps_its_members_when_its_id_is_aliased() -> TestResult {
    let (first, second) = (data_word()?, other_word());
    let rendered = delivered(checked(&mesh(&first, &second)?)?)?;
    let tree = file(&rendered, "rci-root.json")?;
    for alias in keys_at(&tree, "/mws/wlan") {
        let at = |member: &str| tree.pointer(&format!("/mws/wlan/{alias}/{member}"));
        assert_eq!(
            keys_at(&tree, &format!("/mws/wlan/{alias}")),
            ["band", "enable", "ssid"]
        );
        assert_eq!(at("band"), Some(&json!(["0", "1"])), "a network changed");
        assert_eq!(at("enable"), Some(&json!(true)), "a network changed");
    }
    Ok(())
}

/// The capture of the one `show mws wlan` answer `answer`.
pub(super) fn listing(answer: &Value) -> Result<Vec<Captured>, Box<dyn Error>> {
    Ok(listed("show mws wlan")?
        .into_iter()
        .map(|item| answered(&item.name, item.request, answer.clone()))
        .collect())
}
