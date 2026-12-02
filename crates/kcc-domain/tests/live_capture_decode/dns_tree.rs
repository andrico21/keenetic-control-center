//! What the loaded capture's own `show rc` tree says the DNS reads must return: the domain
//! lists by name and the static records, so a test follows whichever capture it replays.

use alloc::collections::BTreeMap;

use kcc_testkit::capture::replay::Replay;
use serde_json::Value;

use crate::capture::{self, TestResult};

/// What a configured domain list holds: whether it has a description, and how many
/// entries it includes and excludes.
pub(crate) type Listed = (bool, usize, usize);

/// The `show rc` tree of the loaded capture; `None` after the skip log without a capture
/// directory.
///
/// # Errors
///
/// A relative directory, or a capture that does not load.
pub(crate) fn tree() -> TestResult<Option<Value>> {
    capture::directory()?
        .map(|directory| Ok(Replay::load(&directory)?.rc_tree()))
        .transpose()
}

/// The domain lists of `tree` by name, as `object-group fqdn` keys them.
pub(crate) fn lists(tree: &Value) -> BTreeMap<String, Listed> {
    let entries = |list: &Value, member: &str| {
        list.get(member)
            .and_then(Value::as_array)
            .map_or(0, Vec::len)
    };
    tree.pointer("/object-group/fqdn")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(name, list)| {
            let described = list.get("description").is_some_and(|text| !text.is_null());
            (
                name.clone(),
                (
                    described,
                    entries(list, "include"),
                    entries(list, "exclude"),
                ),
            )
        })
        .collect()
}

/// The static records of `tree` as `(domain, address)`, sorted.
pub(crate) fn records(tree: &Value) -> Vec<(String, String)> {
    let text = |record: &Value, member: &str| {
        record
            .get(member)
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let mut found: Vec<(String, String)> = tree
        .pointer("/ip/host")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|record| Some((text(record, "domain")?, text(record, "address")?)))
        .collect();
    found.sort();
    found
}
