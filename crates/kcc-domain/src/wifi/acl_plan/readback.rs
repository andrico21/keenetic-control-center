//! The read-backs of an access-list change: the line it writes, and what stays true of the
//! rest of the list.

use kcc_app::workflow::VerificationSpec;
use serde_json::{Value, json};

use crate::{verification::config_spec, wifi::acl::Acl};

/// The most other addresses of a list that a change reads back.
const SAMPLE: usize = 8;

/// A read-back of a list line: its first five words are named in a failure, never the address.
pub(super) fn config_listed(words: Vec<Value>, present: bool) -> VerificationSpec {
    config_spec(words, 5, present)
}

/// The words of the list line of `field` on the interface `name`.
pub(super) fn words(name: &str, field: &str, tail: &str) -> Vec<Value> {
    let mut words: Vec<Value> = ["interface", name, "mac", "access-list", field]
        .map(|word| json!(word))
        .to_vec();
    if !tail.is_empty() {
        words.push(json!(tail));
    }
    words
}

/// The read-backs that stay true whatever the change: the type, and a sample of the
/// addresses other than `except`.
pub(super) fn kept(acl: &Acl, except: &[&str]) -> Vec<VerificationSpec> {
    let others: Vec<&String> = acl
        .addresses
        .iter()
        .filter(|address| {
            !except
                .iter()
                .any(|skipped| skipped.eq_ignore_ascii_case(address))
        })
        .collect();
    let step = others.len().div_ceil(SAMPLE).max(1);
    let mut specs: Vec<VerificationSpec> = others
        .into_iter()
        .step_by(step)
        .map(|address| config_listed(words(&acl.interface, "address", address), true))
        .collect();
    if let Some(mode) = acl.mode {
        specs.push(config_listed(
            words(&acl.interface, "type", mode.word()),
            true,
        ));
    }
    specs
}

/// Whether `spec` reads back the type line.
pub(super) fn is_type(spec: &VerificationSpec) -> bool {
    spec.field.ends_with(" type")
}
