//! An object key that is exactly a name the router uses as the key of a name-keyed map takes
//! that name's alias, in any item and at any depth.
//!
//! Any other key only goes through the shape rules, so a firmware field that a client
//! happens to be called is kept.
//!
//! Planted names are built at run time; no message carries one.

use alloc::collections::BTreeSet;

use serde_json::{Value, json};

use crate::anonymize::{AnonymizeError, Anonymizer, vocabulary::Vocabulary};

/// The keys of `value`, an object.
fn keys(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_object)
        .map_or_default(|object| object.keys().cloned().collect())
}

/// The alias `anonymizer` gives the host, user and schedule names `names`, each learned
/// from the key of the name-keyed map that holds it.
fn learn(anonymizer: &mut Anonymizer, names: [&str; 3]) -> Vec<String> {
    let [host, user, schedule] = names;
    [
        (json!({"known": {"host": {host: {}}}}), "/known/host"),
        (json!({"user": {user: {"tag": ["cli"]}}}), "/user"),
        (json!({"schedule": {schedule: {"action": []}}}), "/schedule"),
    ]
    .iter()
    .filter_map(|(document, pointer)| {
        let written = anonymizer.json(document).ok()?;
        keys(written.pointer(pointer)).into_iter().next()
    })
    .collect()
}

/// A key equal to a name that a map is keyed by is that name's alias, in an object under
/// any key, inside arrays and below other keys; the structure and the members stay.
///
/// # Panics
///
/// Panics when a name is not its alias or the structure changes.
#[test]
fn a_key_equal_to_a_name_of_a_name_keyed_map_takes_its_alias() {
    let mut anonymizer = Anonymizer::new();
    let names = ["planted-host-71", "planted-user-72", "planted-sched-73"];
    let [host, user, schedule] = names;
    let alias = learn(&mut anonymizer, names);
    assert_eq!(alias.len(), 3, "three names learned");
    let answer =
        json!({"unlisted": {host: {"a": 1_u8}, "rows": [{user: {"b": [true]}}, {schedule: null}]}});
    let result = anonymizer.json(&answer);
    let written = result.as_ref().ok();
    assert_eq!(
        keys(written.and_then(|document| document.pointer("/unlisted"))),
        [
            alias.first().cloned().unwrap_or_default(),
            "rows".to_owned()
        ],
        "the host name is its alias"
    );
    assert_eq!(
        written.and_then(|document| document.pointer("/unlisted/rows/0")),
        Some(&json!({alias.get(1).cloned().unwrap_or_default(): {"b": [true]}})),
        "the user name is its alias, its member stays"
    );
    assert_eq!(
        written.and_then(|document| document.pointer("/unlisted/rows/1")),
        Some(&json!({alias.get(2).cloned().unwrap_or_default(): null})),
        "the schedule name is its alias"
    );
}

/// Two distinct names are two aliases, in one object and across kinds.
///
/// # Panics
///
/// Panics when two names share an alias.
#[test]
fn two_names_never_collapse_to_one_alias() {
    let mut anonymizer = Anonymizer::new();
    let alias = learn(
        &mut anonymizer,
        ["planted-host-74", "planted-user-75", "planted-sched-76"],
    );
    let again = learn(
        &mut anonymizer,
        ["planted-host-77", "planted-user-78", "planted-sched-79"],
    );
    let mut all: Vec<String> = alias.into_iter().chain(again).collect();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 6, "six names, six aliases");
    let answer = json!({"x": {"planted-host-74": 1_u8, "planted-host-77": 2_u8}});
    let written = anonymizer.json(&answer);
    assert_eq!(
        keys(written.as_ref().ok().and_then(|document| document.get("x"))).len(),
        2,
        "two keys of one object stay two"
    );
}

/// A name that only a value taught (a client, an SSID) is not an alias as a key.
///
/// A firmware field that a client happens to be called stays a field, and so does a key that
/// only contains a name or spells it in another case, a firmware word, and a secret or a
/// serial even when the router also lists it as the name of a known host.
///
/// # Panics
///
/// Panics when such a key is rewritten or the name of a map key is not.
#[test]
fn only_an_exact_name_of_a_map_key_is_aliased() {
    let mut anonymizer = Anonymizer::new().with_vocabulary(Vocabulary::new(["planted-word-80"]));
    let name = "planted-host-81";
    let learned = [
        json!({"hostname": "planted-client-82"}),
        json!({"ssid": "planted-ssid-83"}),
        json!({"known": {"host": {"planted-word-80": {}}}}),
        json!({"known": {"host": {"planted-secret-84": {}, "planted-serial-85": {}}}}),
        json!({"password": "planted-secret-84"}),
        json!({"serial": "planted-serial-85"}),
        json!({"known": {"host": {name: {}}}}),
    ];
    for document in &learned {
        assert!(anonymizer.json(document).is_ok(), "learning");
    }
    let kept = [
        format!("{name}-x"),
        format!("x{name}"),
        name.to_uppercase(),
        "planted-client-82".to_owned(),
        "planted-ssid-83".to_owned(),
        "planted-word-80".to_owned(),
        "planted-secret-84".to_owned(),
        "planted-serial-85".to_owned(),
        "plain-key".to_owned(),
    ];
    let answer: Value = kept
        .iter()
        .map(|key| (key.clone(), json!(1_u8)))
        .chain([(name.to_owned(), json!(1_u8))])
        .collect::<serde_json::Map<String, Value>>()
        .into();
    let written = anonymizer.json(&answer);
    let found = keys(written.as_ref().ok());
    for key in &kept {
        assert!(found.contains(key), "{key} is not an alias");
    }
    assert!(
        found.len() == kept.len().saturating_add(1) && !found.iter().any(|key| key == name),
        "the map-key name is aliased"
    );
}

/// A name spelled like an alias that is also a key of the firmware is an error.
///
/// The self-check lists no name of that shape, so nothing could tell the key left as it is from
/// an alias. An ordinary name in the same place stays the key, and the alias-shaped name is still
/// its alias where no key of the firmware is spelled like it.
///
/// # Panics
///
/// Panics when the key is written, refused without the firmware key or an ordinary name is
/// refused.
#[test]
fn a_name_spelled_like_an_alias_that_is_a_firmware_key_is_an_error() {
    let (lookalike, ordinary) = (format!("host-{}", 7_u8), "planted-host-88".to_owned());
    let mut anonymizer = Anonymizer::new();
    for name in [&lookalike, &ordinary] {
        assert!(
            anonymizer
                .json(&json!({"known": {"host": {name: {}}}}))
                .is_ok(),
            "learning"
        );
    }
    let answer = json!({lookalike.clone(): 1_u8});
    assert!(
        keys(anonymizer.json(&answer).as_ref().ok()) != [lookalike.clone()],
        "where no firmware key is spelled like it, the name is aliased"
    );
    anonymizer.set_firmware_keys(BTreeSet::from([lookalike, ordinary.clone()]));
    assert_eq!(
        anonymizer.json(&answer),
        Err(AnonymizeError::AliasShapedName),
        "the name of the alias shape"
    );
    assert_eq!(
        keys(
            anonymizer
                .json(&json!({ordinary.clone(): 1_u8}))
                .as_ref()
                .ok()
        ),
        [ordinary],
        "an ordinary name stays the key"
    );
}
