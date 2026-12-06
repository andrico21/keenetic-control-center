//! The change enums of the domains: every variant is replayed or listed with a reason.
//!
//! The variants come from the enums' own source text, so a variant added to an enum has no
//! row in `variants.txt` and fails the check until it is replayed or listed.

use alloc::collections::{BTreeMap, BTreeSet};

use kcc_domain::DomainId;

use crate::{capture::TestResult, table};

/// The variant table: `<Enum> | <Variant> | <DomainId>/<op> ... | replayed or not driven: <reason>`.
const VARIANTS: &str = include_str!("variants.txt");

/// Each change enum with its domain and its source text.
const ENUMS: [(&str, DomainId, &str); 4] = [
    ("DnsChange", DomainId::Dns, include_str!("../../src/dns.rs")),
    (
        "SegmentOption",
        DomainId::Segments,
        include_str!("../../src/segments/options/model.rs"),
    ),
    (
        "VpnClientChange",
        DomainId::VpnClients,
        include_str!("../../src/vpn_clients.rs"),
    ),
    (
        "VpnServerChange",
        DomainId::VpnServers,
        include_str!("../../src/vpn_servers.rs"),
    ),
];

/// The names of the variants of `pub enum <name>` in `source`.
pub(crate) fn parse(source: &str, name: &str) -> Vec<String> {
    let header = format!("pub enum {name} {{");
    let mut inside = false;
    let mut found = Vec::new();
    for line in source.lines() {
        if line == header {
            inside = true;
            continue;
        }
        if !inside {
            continue;
        }
        if line == "}" {
            break;
        }
        if line.starts_with("    ") && !line.starts_with("     ") {
            let word: String = line
                .trim_start()
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            if word
                .chars()
                .next()
                .is_some_and(|first| first.is_ascii_uppercase())
            {
                found.push(word);
            }
        }
    }
    found
}

/// One row of the variant table.
pub(crate) struct Row {
    /// The registry operations the variant belongs to, as `DomainId/op`.
    pub ops: Vec<&'static str>,
    /// `replayed` or `not driven: <reason>`.
    pub status: &'static str,
}

/// The rows of the variant table, keyed by `Enum/Variant`.
pub(crate) fn rows() -> TestResult<BTreeMap<String, Row>> {
    Ok(table::rows(VARIANTS, 4)?
        .into_iter()
        .map(|fields| {
            let key = format!(
                "{}/{}",
                fields.first().copied().unwrap_or_default(),
                fields.get(1).copied().unwrap_or_default()
            );
            let row = Row {
                ops: fields
                    .get(2)
                    .map_or_default(|ops| ops.split_whitespace().collect()),
                status: fields.get(3).copied().unwrap_or_default(),
            };
            (key, row)
        })
        .collect())
}

/// The change enum of `domain`, if it has one.
pub(crate) fn enum_of(domain: DomainId) -> Option<&'static str> {
    ENUMS
        .iter()
        .find(|(_, enum_domain, _)| *enum_domain == domain)
        .map(|(name, _, _)| *name)
}

/// The problems of `listed` against the enums parsed from `sources` (name, source): a
/// variant with no row, a row without a variant, and a status that is neither
/// `replayed` nor `not driven` with a reason.
pub(crate) fn problems(sources: &[(&str, &str)], listed: &BTreeMap<String, Row>) -> Vec<String> {
    let mut found = Vec::new();
    let mut known = BTreeSet::new();
    for (name, source) in sources {
        for variant in parse(source, name) {
            let key = format!("{name}/{variant}");
            if !listed.contains_key(&key) {
                found.push(format!("{key}: a change variant with no row"));
            }
            let _first: bool = known.insert(key);
        }
    }
    for (key, row) in listed {
        if !known.contains(key) {
            found.push(format!("{key}: a row the enum lacks"));
        }
        if row.status != "replayed" && !row.status.starts_with("not driven: ") {
            found.push(format!(
                "{key}: neither replayed nor not driven with a reason"
            ));
        }
        if row.ops.is_empty() {
            found.push(format!("{key}: no registry operation named"));
        }
    }
    found
}

/// The change enums as `(name, source)`.
pub(crate) fn sources() -> Vec<(&'static str, &'static str)> {
    ENUMS
        .iter()
        .map(|(name, _, source)| (*name, *source))
        .collect()
}

/// Every registry operation the variant table names, as `DomainId/op`.
pub(crate) fn covered_ops(listed: &BTreeMap<String, Row>) -> BTreeSet<String> {
    listed
        .values()
        .flat_map(|row| row.ops.iter().map(|op| (*op).to_owned()))
        .collect()
}
