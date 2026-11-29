//! Named account and tag expectations.

use kcc_app::workflow::{PresencePredicate, VerificationSpec};
use serde_json::Value;

use crate::{ChangeOp, DomainError, Result, pointer};

/// Keeps secret checks and verifies the intended account and each changed tag in the
/// router's `show rc user`, an object keyed by login name whose `tag` is a list.
///
/// # Errors
///
/// Returns an error when a reply or a plan does not have the expected shape
/// ([`DomainError::InvalidResponse`]).
pub(super) fn specs(operation: &ChangeOp, name: &str) -> Result<Vec<VerificationSpec>> {
    let first = operation
        .requests
        .first()
        .ok_or(DomainError::InvalidResponse)?;
    let path = || vec!["show".to_owned(), "rc".to_owned()];
    let entry = format!("/user/{}", pointer::escape(name));
    let mut specs = operation.verify.clone();
    specs.push(VerificationSpec::presence(
        path(),
        entry.clone(),
        if first.value().get("no") == Some(&Value::Bool(true)) {
            PresencePredicate::Absent
        } else {
            PresencePredicate::Present
        },
    ));
    for request in operation
        .requests
        .iter()
        .filter(|request| request.path == "user tag")
    {
        let tag = request
            .value()
            .get("tag")
            .ok_or(DomainError::InvalidResponse)?;
        specs.push(VerificationSpec::collection(
            path(),
            format!("{entry}/tag"),
            tag.clone(),
            request.value().get("no") != Some(&Value::Bool(true)),
        ));
    }
    Ok(specs)
}
