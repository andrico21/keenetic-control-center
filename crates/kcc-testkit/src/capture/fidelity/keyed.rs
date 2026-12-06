//! The learned names the anonymizer aliases as keys, and the keys of the firmware it leaves
//! alone.
//!
//! A key outside a name-keyed map is aliased only when it is exactly a learned name that the
//! capture's own answers use as the key of a name-keyed map (a proxy or a user that one answer
//! keys by name and another lists as a plain key), and only when no key of the firmware is
//! spelled like it. A key of the firmware is a key at a place that is not such a map, unless
//! that object is made of such names whose members are all objects (a map the anonymizer has
//! no rule for), and a word of the firmware's command language: the offline catalog's command
//! words and argument names, which hold the keys of the configuration tree. A name that is
//! also one of those keys is left as it is, so the self-check refuses the capture (the name
//! is in the file) instead of the schema being renamed. This reads the raw answers, with the
//! same map places [`Holder`] gives the schema, so the check does not trust the anonymizer's
//! own record of them.

use alloc::collections::BTreeSet;
use std::sync::OnceLock;

use kcc_catalog::Catalog;
use kcc_rci::version::{FirmwareVersion, Stage};
use serde_json::{Map, Value};

use super::holder::Holder;
use crate::{
    anonymize::{Identifier, IdentifierKind},
    capture::{Captured, Raw, RawBody},
};

/// The words of the firmware's command language: every word of a command path and every
/// argument name of the offline 5.1 catalog.
fn command_words() -> &'static BTreeSet<String> {
    static WORDS: OnceLock<BTreeSet<String>> = OnceLock::new();
    WORDS.get_or_init(|| {
        Catalog::for_firmware_and_model(FirmwareVersion::new(5, 1, Stage::Release, 0, 0), None)
            .ok()
            .map_or_default(|catalog| {
                catalog
                    .commands()
                    .flat_map(|command| {
                        command
                            .path
                            .split(' ')
                            .map(str::to_owned)
                            .chain(command.arguments.keys().cloned())
                    })
                    .collect()
            })
    })
}

/// Calls `visit` for every object of every JSON answer of `captured`, with where it sits.
fn walk<'run>(
    captured: &'run [Captured],
    mut visit: impl FnMut(&'run Map<String, Value>, Holder<'run>),
) {
    for (item, result) in captured {
        let Ok(RawBody(Raw::Json(value))) = result else {
            continue;
        };
        let mut pending = vec![(value, Holder::root(&item.request, value))];
        while let Some((node, holder)) = pending.pop() {
            match node {
                Value::Object(object) => {
                    visit(object, holder);
                    for (key, member) in object {
                        pending.push((member, holder.below(key, member)));
                    }
                }
                Value::Array(members) => pending.extend(
                    members
                        .iter()
                        .map(|member| (member, Holder::element(holder.is_secret()))),
                ),
                Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
            }
        }
    }
}

/// The values among `identifiers` that are names (a host, SSID, user or schedule name) and
/// are the key of a name-keyed map in some JSON answer of `captured`.
fn named<'run>(captured: &[Captured], identifiers: &'run [Identifier]) -> BTreeSet<&'run str> {
    let learned: BTreeSet<&str> = identifiers
        .iter()
        .filter(|identifier| match identifier.kind {
            IdentifierKind::Host
            | IdentifierKind::Ssid
            | IdentifierKind::User
            | IdentifierKind::Schedule => true,
            IdentifierKind::Serial
            | IdentifierKind::Secret
            | IdentifierKind::Mac
            | IdentifierKind::Address => false,
        })
        .map(|identifier| identifier.value.as_str())
        .collect();
    let mut found = BTreeSet::new();
    walk(captured, |object, holder| {
        if holder.is_name_keyed() {
            found.extend(
                object
                    .keys()
                    .filter_map(|key| learned.get(key.as_str()).copied()),
            );
        }
    });
    found
}

/// The keys of the firmware among those of `captured`, and the offline catalog's: those at a
/// place that is no name-keyed map, less the objects made of `names` that hold objects.
fn firmware_keys(captured: &[Captured], names: &BTreeSet<&str>) -> BTreeSet<String> {
    let mut keys: BTreeSet<String> = command_words().clone();
    walk(captured, |object, holder| {
        let map = !object.is_empty()
            && object
                .iter()
                .all(|(key, member)| names.contains(key.as_str()) && member.is_object());
        if !holder.is_name_keyed() && !map {
            keys.extend(object.keys().cloned());
        }
    });
    keys
}

/// The keys of the firmware that `captured` and the offline catalog hold, for a run that
/// learned `identifiers`.
pub(in crate::capture) fn firmware(
    captured: &[Captured],
    identifiers: &[Identifier],
) -> BTreeSet<String> {
    firmware_keys(captured, &named(captured, identifiers))
}

/// The learned names among `identifiers` that the anonymizer aliases as a key: those some
/// JSON answer of `captured` uses as the key of a name-keyed map, less the keys of the
/// firmware.
pub(super) fn keyed<'run>(
    captured: &[Captured],
    identifiers: &'run [Identifier],
) -> BTreeSet<&'run str> {
    let mut names = named(captured, identifiers);
    let firmware = firmware_keys(captured, &names);
    names.retain(|name| !firmware.contains(*name));
    names
}
