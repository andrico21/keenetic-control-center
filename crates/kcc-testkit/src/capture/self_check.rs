//! The self-check of a written capture.

pub mod hits;
pub mod place;
mod structure;
mod survivors;
mod trace;

use alloc::collections::BTreeSet;
use std::{fs, io, path::Path};

use serde_json::Value;

use self::hits::Explain;
use super::{
    CaptureError, INTERFACE_STAT_PREFIX, MANIFEST, Rendered, detector::Detector, items, withheld,
};

/// Scans every file this run wrote into `directory` (`rendered`'s files and the manifest)
/// for every identifier; on a hit or any error it deletes `directory`.
///
/// Each file is scanned as written and percent-decoded, with Unicode case ignored: a value
/// of six or more characters anywhere, a shorter one as a whole word, the rule the
/// anonymizer replaces by; a MAC in its colon, hyphen, dotted and bare spelling; a learned
/// IPv4 address also dashed, underscored or zero-padded; a learned IPv6 address's `/48`
/// also inside any other IPv6 address. Any global or unique-local IPv6 address outside
/// `2001:db8::/32`, and any link-local or multicast address that may carry one, is a leak
/// too, learned or not. Of the manifest only the words the router decided are scanned, not
/// the fixed item names.
///
/// A short generic name an owner chose (a host, SSID, user or schedule name of fewer than six
/// ASCII letters) is not looked for in a key of a JSON data file that is, spelled exactly so, a
/// word of the firmware's command language (see `structure`): the anonymizer cannot rename such a
/// key without changing the router's schema, and it is not the owner's. As a value, in a key no
/// command has, in the manifest, and for every other identifier the rule is the one above.
///
/// Then every data file is read as the anonymizer's rules read it (see `survivors`): a
/// credential or identity member that was not replaced, and any PEM block, URL userinfo or
/// token that the shape rules would still replace, is a leak whether or not a run learned it.
/// An item the anonymizer withheld (the manifest lists it as `not-settled`, its text never
/// settled under those rules, or as `alias-shaped-name`, a name of the router has the shape of
/// an alias this tool writes) refuses the capture too.
///
/// # Errors
///
/// [`CaptureError::IdentifierLeaked`] naming the first file and the kind of identifier and
/// listing every hit without a value (see [`hits::LeakHit`]); [`CaptureError::Io`] when
/// reading or deleting fails. Either way the directory is deleted first.
#[inline]
pub fn self_check(directory: &Path, rendered: &Rendered) -> Result<(), CaptureError> {
    let outcome = withheld::refuse(rendered)
        .and_then(|()| scan(directory, rendered))
        .and_then(|()| survivors::scan(directory, rendered));
    if outcome.is_err() {
        fs::remove_dir_all(directory)?;
    }
    outcome
}

/// The self-check without the deletion: every leak, or the first I/O error.
///
/// # Errors
///
/// As [`self_check`].
fn scan(directory: &Path, rendered: &Rendered) -> Result<(), CaptureError> {
    let detector = Detector::new(&rendered.identifiers);
    let fixed = fixed_words();
    let tokens = fixed_tokens(&fixed);
    let names: BTreeSet<&str> = rendered
        .files
        .keys()
        .map(String::as_str)
        .chain([MANIFEST])
        .collect();
    let mut first = None;
    let mut found = Vec::new();
    for name in names {
        let written = fs::read_to_string(directory.join(name))?;
        let manifest = (name == MANIFEST)
            .then(|| serde_json::from_str::<Value>(&written).map_err(io::Error::other))
            .transpose()?;
        let scanned = manifest
            .as_ref()
            .map_or_else(|| written.clone(), |parsed| router_words(parsed, &fixed));
        let data = manifest
            .is_none()
            .then(|| structure::data_of(name, &written));
        let blanked = data.as_deref().unwrap_or(&scanned);
        let Some((kind, _)) = detector.finding_in(&scanned, blanked) else {
            continue;
        };
        let _: &mut (String, _) = first.get_or_insert_with(|| (name.to_owned(), kind));
        let explain = Explain::new(name, &detector, rendered);
        let mut file_hits = manifest.as_ref().map_or_else(
            || explain.in_lines(&written, blanked),
            |parsed| explain.in_manifest(parsed, &fixed, &tokens),
        );
        if file_hits.is_empty() {
            file_hits.push(explain.whole_file(kind));
        }
        found.extend(file_hits);
    }
    match first {
        Some((item, kind)) => Err(CaptureError::IdentifierLeaked {
            item,
            kind,
            hits: found,
        }),
        None => Ok(()),
    }
}

/// The words of the manifest that never come from the router: its keys and the name and
/// file name of every fixed item.
fn fixed_words() -> BTreeSet<String> {
    let keys = ["hw_id", "title", "items", "name", "file", "skipped"].map(str::to_owned);
    items()
        .into_iter()
        .flat_map(|item| {
            ["json", "txt"]
                .map(|extension| format!("{}.{extension}", item.name))
                .into_iter()
                .chain([item.name])
        })
        .chain(keys)
        .collect()
}

/// The parts of the fixed words and of the interface-stat item prefix between the
/// separators `-`, `_`, `.` and `/`: the only text a diagnostic shows beside a match.
fn fixed_tokens(fixed: &BTreeSet<String>) -> BTreeSet<String> {
    fixed
        .iter()
        .map(String::as_str)
        .chain([INTERFACE_STAT_PREFIX])
        .flat_map(|word| word.split(['-', '_', '.', '/']))
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Every key and string of `manifest` that is not in `fixed`, one per line: the parts the
/// router decided (identity, interface ids, skip reasons).
fn router_words(manifest: &Value, fixed: &BTreeSet<String>) -> String {
    let mut pending = vec![manifest];
    let mut words = String::new();
    let mut push = |word: &str| {
        if !fixed.contains(word) {
            words.push_str(word);
            words.push('\n');
        }
    };
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(object) => {
                for (key, member) in object {
                    push(key);
                    pending.push(member);
                }
            }
            Value::Array(members) => pending.extend(members),
            Value::String(word) => push(word),
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
    words
}

#[cfg(test)]
mod agreement_tests;
#[cfg(test)]
mod collision_tests;
#[cfg(test)]
mod context_tests;
#[cfg(test)]
mod generated_tests;
#[cfg(test)]
mod hit_tests;
#[cfg(test)]
mod leak_tests;
#[cfg(test)]
mod lookalike_tests;
#[cfg(test)]
mod pipeline_tests;
#[cfg(test)]
mod place_other_tests;
#[cfg(test)]
mod place_tests;
#[cfg(test)]
mod place_value_tests;
#[cfg(test)]
mod render_tests;
#[cfg(test)]
mod residual_tests;
#[cfg(test)]
mod spelling_tests;
#[cfg(test)]
mod structural_guards_tests;
#[cfg(test)]
mod structural_places_tests;
#[cfg(test)]
mod structural_tests;
#[cfg(test)]
mod survivor_tests;
#[cfg(test)]
mod wlan_names_tests;
#[cfg(test)]
mod wlan_places_tests;
#[cfg(test)]
mod wlan_tests;
