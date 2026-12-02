//! JSON shape comparison: paths and kinds, never values.

use alloc::collections::BTreeSet;

use serde_json::Value;

/// The kind name of a JSON value.
const fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// A map key as a path segment: kept when it looks like a field name
/// (`^[A-Za-z][A-Za-z0-9_-]{0,63}$`), else `*`.
fn segment(key: &str) -> &str {
    let mut characters = key.chars();
    let field = key.len() <= 64
        && characters
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic())
        && characters.all(|rest| rest.is_ascii_alphanumeric() || matches!(rest, '_' | '-'));
    if field { key } else { "*" }
}

/// Every path of `value` with its kind.
///
/// Array elements share the path `[]`, so array lengths do not matter, and the entries of
/// an object at one of the `keyed` paths (a map keyed by name) share the path `*`, so its
/// names do not matter.
pub(crate) fn shape(value: &Value, keyed: &[&str]) -> BTreeSet<(String, &'static str)> {
    let mut found = BTreeSet::new();
    walk(value, "$".to_owned(), keyed, &mut found);
    found
}

/// Adds `value` at `path` and everything below it to `found`.
fn walk(value: &Value, path: String, keyed: &[&str], found: &mut BTreeSet<(String, &'static str)>) {
    match value {
        Value::Object(fields) => {
            let named = keyed.contains(&path.as_str());
            for (key, inner) in fields {
                let member = if named { "*" } else { segment(key) };
                walk(inner, format!("{path}.{member}"), keyed, found);
            }
        }
        Value::Array(elements) => {
            for inner in elements {
                walk(inner, format!("{path}[]"), keyed, found);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
    let _new: bool = found.insert((path, kind(value)));
}

/// The paths of the captured item `item` that a fixture or a capture may lack.
///
/// These are fields the router writes only for some rows or at some moments, so two
/// captures of one router differ in them; everything below a listed path is optional too.
/// Each must be reviewed before it is listed; a real-shape fixture still carries every one
/// of them, so the decoders that meet them stay tested.
pub(crate) fn optional_paths(item: &str) -> &'static [&'static str] {
    match item {
        // Only on a station that is roaming between access points at that moment.
        "show-associations" => &["$.station[].roam"],
        // The same roaming state on the host row of a station that is roaming, and the
        // device description only on a host that announces itself over SSDP.
        "show-ip-hotspot" => &["$.host[].roam", "$.host[].ssdp"],
        // Only on a record the log collapsed from a repeated message.
        "show-log" => &["$.log.*.message.repeated"],
        // Only while an extender checks for a firmware update.
        "show-mws-member" => &["$[].fw-checking"],
        // Only while a device holds a UPnP port mapping; with none the router answers `{}`.
        "show-upnp-redirect" => &["$.entry"],
        // Only while a DNS-over-HTTPS upstream is configured; runs 6 and 7 had none.
        "show-rc-dns-proxy" => &["$.dns-proxy.https"],
        // Only while a static DNS record (`ip host`) is configured; run 7 had none.
        "rci-root" => &["$.ip.host"],
        _ => &[],
    }
}

/// The paths with kinds that only one of `fixture` and `captured` has.
///
/// Each line names a path, a kind and the side; no value appears. The entries of the maps
/// at `keyed` paths compare as one entry `*` (see [`shape`]). A path listed in `optional`,
/// and every path below it, may be absent from one side when that side lacks the listed
/// path itself; where both sides have the listed path, every kind below it must match.
pub(crate) fn differences(
    fixture: &Value,
    captured: &Value,
    keyed: &[&str],
    optional: &[&str],
) -> Vec<String> {
    let expected = shape(fixture, keyed);
    let actual = shape(captured, keyed);
    let one_sided = |path: &str, other: &BTreeSet<(String, &'static str)>| {
        optional.iter().any(|listed| {
            let below = path
                .strip_prefix(listed)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '[']));
            below && !other.iter().any(|(there, _)| there == listed)
        })
    };
    let only_fixture = expected
        .difference(&actual)
        .filter(|(path, _)| !one_sided(path, &actual))
        .map(|(path, kind)| format!("{path} ({kind}) only in the fixture"));
    let only_capture = actual
        .difference(&expected)
        .filter(|(path, _)| !one_sided(path, &expected))
        .map(|(path, kind)| format!("{path} ({kind}) only in the capture"));
    only_fixture.chain(only_capture).collect()
}
