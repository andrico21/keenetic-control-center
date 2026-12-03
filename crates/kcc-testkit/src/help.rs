//! The router's command completion (`help`), answered from the offline catalog's tree.
//!
//! **captured**: KN-1811 5.1.10, the request and response shape only (from a browser
//! capture of the router's own CLI page). **assumed**: other models, 4.3 and 5.0, and
//! every keyword, hint and description: the catalog carries no manual text, so the
//! descriptions here are synthetic.

use alloc::collections::BTreeMap;

use kcc_catalog::Catalog;
use kcc_rci::version::{FirmwareVersion, Stage};
use serde_json::{Map, Value, json};

use crate::model::Firmware;

/// The catalog of a simulated router's firmware line and model.
pub(crate) fn catalog_for(firmware: Firmware, hardware_id: &str) -> Option<Catalog> {
    let (major, minor) = match firmware {
        Firmware::V4_3 => (4, 3),
        Firmware::V5_0 => (5, 0),
        Firmware::V5_1 => (5, 1),
    };
    Catalog::for_firmware_and_model(
        FirmwareVersion::new(major, minor, Stage::Release, 0, 0),
        Some(hardware_id),
    )
    .ok()
}

/// The status a router answers a command it does not know, with.
pub(crate) fn unknown_command() -> Value {
    json!({"status":[{"status":"error","code":"7405570","ident":"Core::Configurator","message":"no such command: help."}]})
}

/// The answer to one `help` item: `{"help": [{"help": {..}}, ..]}`, one entry per prefix.
///
/// A prefix with a planted answer gets it verbatim; every other prefix is answered from
/// `catalog`.
pub(crate) fn answer(
    catalog: &Catalog,
    planted: &BTreeMap<String, Value>,
    prefixes: &[Value],
) -> Value {
    let entries = prefixes
        .iter()
        .map(|prefix| {
            let text = prefix.as_str().unwrap_or_default();
            let inner = planted
                .get(text)
                .cloned()
                .unwrap_or_else(|| from_catalog(catalog, text));
            json!({ "help": inner })
        })
        .collect::<Vec<_>>();
    json!({ "help": entries })
}

/// The members of one answer for `prefix`: its completion, its hint and the sub-commands.
fn from_catalog(catalog: &Catalog, prefix: &str) -> Value {
    let words = prefix.split_whitespace().collect::<Vec<_>>();
    let whole = prefix.is_empty() || prefix.ends_with(char::is_whitespace);
    let (head, partial) = match words.split_last() {
        Some((last, head)) if !whole => (head, *last),
        _ => (words.as_slice(), ""),
    };
    let next = catalog.next_words(head);
    let candidates = next
        .keywords
        .iter()
        .filter(|keyword| keyword.starts_with(partial))
        .collect::<Vec<_>>();
    let mut members = Map::new();
    let shared = candidates.iter().skip(1).fold(
        candidates.first().map_or("", |first| first.as_str()),
        |common, keyword| {
            let length = common
                .chars()
                .zip(keyword.chars())
                .take_while(|(left, right)| left == right)
                .map(|(character, _)| character.len_utf8())
                .sum::<usize>();
            common.get(..length).unwrap_or_default()
        },
    );
    let completion = shared.strip_prefix(partial).unwrap_or_default();
    drop(members.insert("completion".to_owned(), json!(completion)));
    let hint = if whole {
        next.arguments
            .iter()
            .map(|name| format!("{{{name}}}"))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        String::new()
    };
    drop(members.insert("hint".to_owned(), json!(hint)));
    let only_the_word =
        candidates.len() == 1 && candidates.first().is_some_and(|word| *word == partial);
    if !only_the_word {
        let command = candidates
            .iter()
            .map(|keyword| {
                (
                    (*keyword).clone(),
                    json!({"description": format!("Synthetic description of {keyword}.")}),
                )
            })
            .collect::<Map<String, Value>>();
        drop(members.insert("command".to_owned(), Value::Object(command)));
    }
    Value::Object(members)
}
